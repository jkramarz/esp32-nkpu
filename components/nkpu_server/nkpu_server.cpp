#include "nkpu_server.h"

#include <algorithm>
#include <cinttypes>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <strings.h>

#include <esp_efuse.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#include <lwip/inet.h>
#include <lwip/ip6.h>
#include <lwip/sockets.h>
#include <lwip/tcpip.h>
#include <lwip/udp.h>
#include <mbedtls/platform_util.h>

#include "esphome/core/hal.h"
#include "esphome/core/log.h"

#include "nkpu_protocol.h"

namespace esphome::nkpu_server {

static const char *const TAG = "nkpu_server";

const char *state_to_string(State state) {
  switch (state) {
    case State::UNPROVISIONED:
      return "unprovisioned";
    case State::PENDING:
      return "pending";
    case State::LOCKED:
      return "locked";
    case State::ACTIVE:
      return "active";
  }
  return "unknown";
}

void NkpuServer::setup() {
  if (this->key_storage_ == KeyStorage::NVS)
    this->load_at_boot_();

  // web_server_base only listens once a consumer calls init(), and this
  // component may be the only one. init() is reference-counted. Not
  // add_handler(): admin_token is this component's own protection, and a
  // client cannot log in to web_server anyway.
  this->base_->init();
  this->base_->add_handler_without_auth(&this->handler_);

  // The worker first: every packet the listeners accept is queued to it, so
  // there is no point (and no safety) in accepting packets while it cannot
  // run. The queue leaks nothing on failure — start_unlock_worker_ cleans up
  // after itself.
  if (this->start_unlock_worker_()) {
    if (!this->start_listeners_())
      this->set_last_error_("Cannot start the DHCP listeners");
  } else {
    this->set_last_error_("Cannot start the unlock worker");
  }

  // on_state_change fires once at boot with the initial state.
  this->setup_done_ = true;
  this->fire_(this->state_callback_, std::string(state_to_string(this->state_)));
  this->schedule_publish_();
}

NkpuServer::~NkpuServer() { this->stop_listeners_(); }

// After Wi-Fi, like web_server: the listeners need the network stack.
float NkpuServer::get_setup_priority() const { return setup_priority::WIFI - 1.0f; }

void NkpuServer::dump_config() {
  ESP_LOGCONFIG(TAG,
                "NKPU server (BitLocker Network Unlock):\n"
                "  Key storage: %s\n"
                "  Require password: %s\n"
                "  Admin token: %s\n"
                "  State: %s",
                this->key_storage_ == KeyStorage::RAM ? "ram" : "nvs", YESNO(this->require_password_),
                YESNO(this->has_admin_token()), state_to_string(this->state_));
  if (this->require_password_)
    ESP_LOGCONFIG(TAG, "  PBKDF2 iterations: %" PRIu32, this->pbkdf2_iterations_);
  ESP_LOGCONFIG(TAG,
                "  Auth backoff: %u failures, then %" PRIu32 " s lockout\n"
                "  Flash encryption: %s\n"
                "  NVS encryption: %s",
                this->max_failures_, this->lockout_ms_ / 1000, YESNO(esp_efuse_is_flash_encryption_enabled()),
                YESNO(this->store_.is_encrypted()));
  {
    LockGuard guard(this->info_lock_);
    if (!this->last_error_.empty())
      ESP_LOGCONFIG(TAG, "  Last error: %s", this->last_error_.c_str());
  }

  if (!this->has_admin_token())
    ESP_LOGW(TAG, "No admin_token: anyone on the network can provision, deactivate and wipe");
  if (this->stores_plaintext_key_in_plaintext_nvs_())
    ESP_LOGW(TAG, "Key is stored in plaintext and NVS is not encrypted: anyone holding the device can read "
                  "it. See the flash encryption guide in the README.");
}

bool NkpuServer::stores_plaintext_key_in_plaintext_nvs_() const {
  return this->key_storage_ == KeyStorage::NVS && !this->require_password_ && !this->store_.is_encrypted();
}

void NkpuServer::load_at_boot_() {
  LockGuard guard(this->lock_);
  if (!this->store_.open()) {
    this->set_last_error_("NVS is not available");
    return;
  }
  if (!this->store_.exists()) {
    ESP_LOGI(TAG, "No stored key");
    return;
  }

  std::string error;
  KeyStore::LoadResult result = this->load_stored_key_(error, nullptr);
  if (this->require_password_) {
    if (result == KeyStore::LoadResult::NEEDS_PASSWORD) {
      ESP_LOGI(TAG, "Stored key is encrypted; waiting for /activate");
      this->set_state_(State::LOCKED);
      return;
    }
    this->clear_key_();
    if (result == KeyStore::LoadResult::OK)
      error = "it is not encrypted, but require_password is set. Wipe and provision again";
    this->set_last_error_("Stored key ignored: " + error);
    return;
  }

  // Without require_password, the stored key activates itself, like JNKPU
  // reading its key file.
  if (result == KeyStore::LoadResult::NEEDS_PASSWORD)
    error = "it is encrypted, but require_password is not set";
  if (result != KeyStore::LoadResult::OK) {
    this->set_last_error_("Stored key ignored: " + error);
    this->fire_(this->activate_callback_, false);
    return;
  }
  ESP_LOGI(TAG, "Activated the stored key");
  this->set_state_(State::ACTIVE);
  this->fire_(this->activate_callback_, true);
}

KeyStore::LoadResult NkpuServer::load_stored_key_(std::string &error, const std::string *password) {
  std::vector<uint8_t> payload;
  ScopedWipe<std::vector<uint8_t>> wipe_payload{payload};
  KeyStore::LoadResult result = this->store_.load(payload, error, password);
  if (result == KeyStore::LoadResult::ABSENT)
    error = "No stored key";
  if (result != KeyStore::LoadResult::OK)
    return result;
  uint32_t derived_ms = millis();
  if (!parse_key(reinterpret_cast<const char *>(payload.data()), payload.size(), this->key_, error, &this->rsa_ctx_))
    return KeyStore::LoadResult::ERROR;
  ESP_LOGI(TAG, "Stored key derived and checked in %u ms", static_cast<unsigned>(millis() - derived_ms));
  this->key_loaded_ = true;
  return KeyStore::LoadResult::OK;
}

bool NkpuServer::check_token(const optional<std::string> &authorization) const {
  if (this->admin_token_ == nullptr)
    return true;
  if (!authorization.has_value())
    return false;

  static constexpr const char *PREFIX = "Bearer ";
  static constexpr size_t PREFIX_LEN = 7;
  const std::string &header = authorization.value();
  if (header.size() < PREFIX_LEN || strncasecmp(header.c_str(), PREFIX, PREFIX_LEN) != 0)
    return false;

  // Runs over the whole expected token whatever the given one is, so the
  // time taken does not depend on where they first differ.
  const char *given = header.c_str() + PREFIX_LEN;
  size_t given_len = header.size() - PREFIX_LEN;
  size_t expected_len = strlen(this->admin_token_);
  uint8_t diff = given_len != expected_len;
  for (size_t i = 0; i < expected_len; i++) {
    char c = i < given_len ? given[i] : 0;
    diff |= static_cast<uint8_t>(c ^ this->admin_token_[i]);
  }
  return diff == 0;
}

uint32_t NkpuServer::blocked_ms_(const Backoff &backoff, uint32_t now) const {
  if (backoff.failures == 0)
    return 0;
  // 1 s, 2 s, 4 s, ... after each failure, then the lockout once
  // max_failures failures in a row are reached.
  uint32_t wait = this->lockout_ms_;
  if (backoff.failures < this->max_failures_)
    wait = std::min<uint32_t>(this->lockout_ms_, uint32_t{1000} << std::min(backoff.failures - 1, 20));
  uint32_t elapsed = now - backoff.last_failure_ms;
  return elapsed >= wait ? 0 : wait - elapsed;
}

uint32_t NkpuServer::auth_blocked_ms(bool token, bool password) {
  LockGuard guard(this->auth_lock_);
  uint32_t now = millis();
  uint32_t blocked = 0;
  if (token)
    blocked = std::max(blocked, this->blocked_ms_(this->token_backoff_, now));
  if (password)
    blocked = std::max(blocked, this->blocked_ms_(this->password_backoff_, now));
  if (blocked != 0)
    this->auth_failure_count_++;
  return blocked;
}

void NkpuServer::auth_result(Secret secret, bool ok) {
  LockGuard guard(this->auth_lock_);
  Backoff &backoff = secret == Secret::TOKEN ? this->token_backoff_ : this->password_backoff_;
  if (ok) {
    backoff.failures = 0;
    return;
  }
  if (backoff.failures < UINT8_MAX)
    backoff.failures++;
  backoff.last_failure_ms = millis();
  this->auth_failure_count_++;
  this->schedule_publish_();
  uint32_t wait = this->blocked_ms_(backoff, backoff.last_failure_ms);
  ESP_LOGW(TAG, "Wrong %s (%u in a row): next attempt in %" PRIu32 " s",
           secret == Secret::TOKEN ? "token" : "password", backoff.failures, (wait + 999) / 1000);
}

// --- Management ---

Result NkpuServer::provision(const std::vector<uint8_t> &body) {
  LockGuard guard(this->lock_);
  const bool ram = this->key_storage_ == KeyStorage::RAM;
  // Replacing keys always takes an explicit /wipe first, so a stray
  // provision cannot overwrite the key existing bindings depend on.
  if (this->state_ != State::UNPROVISIONED) {
    if (ram)
      this->fire_(this->activate_callback_, false);
    return Result::text(409, "Already provisioned. Wipe first.");
  }

  std::string error;
  uint32_t derived_ms = millis();
  if (!parse_key(reinterpret_cast<const char *>(body.data()), body.size(), this->key_, error, &this->rsa_ctx_)) {
    ESP_LOGW(TAG, "Provision rejected: %s", error.c_str());
    if (ram)
      this->fire_(this->activate_callback_, false);
    return {400, "text/plain", error};
  }
  this->key_loaded_ = true;
  KeyInfo info = key_info(this->key_);
  ESP_LOGI(TAG, "Provisioned an RSA-%u key in %u ms (SHA-1 of the modulus: %s)", static_cast<unsigned>(info.bits),
           static_cast<unsigned>(millis() - derived_ms), info.sha1_fingerprint.c_str());

  if (ram) {
    // Nothing to store, so provisioning activates directly.
    this->set_state_(State::ACTIVE);
    this->fire_(this->activate_callback_, true);
    return Result::text(200, "Provisioned and active.");
  }
  // Provisioning never writes to flash; the first /activate stores the key.
  this->set_state_(State::PENDING);
  return Result::text(200, "Provisioned. POST /activate to store the key and serve it.");
}

Result NkpuServer::activate(const std::vector<uint8_t> &body) {
  // {"password": "..."} with require_password, else no body.
  std::string password;
  ScopedWipe<std::string> wipe_password{password};
  bool has_password = false;
  if (!body.empty()) {
    JsonDocument doc(WipingAllocator::instance());
    bool valid = !deserializeJson(doc, reinterpret_cast<const char *>(body.data()), body.size()) &&
                 doc.is<JsonObject>();
    JsonVariantConst value = doc["password"];
    has_password = valid && !value.isNull();
    if (!valid || (has_password && !value.is<const char *>())) {
      this->fire_(this->activate_callback_, false);
      return Result::text(400, valid ? "The password must be a string" : "Invalid JSON");
    }
    if (has_password) {
      const char *p = value.as<const char *>();
      password.reserve(strlen(p));
      password = p;
    }
  }
  return this->run_activation_(password, has_password, "/activate");
}

Result NkpuServer::activate_(const std::string &password, bool has_password, const char *source) {
  LockGuard guard(this->lock_);
  Result result = this->activate_locked_(password, has_password, source);
  this->fire_(this->activate_callback_, result.status == 200);
  return result;
}

Result NkpuServer::activate_locked_(const std::string &password, bool has_password, const char *source) {
  if (this->state_ == State::ACTIVE)
    return Result::text(409, "Already active.");
  if (this->state_ == State::UNPROVISIONED)
    return Result::text(409, "No key to activate. Provision first.");
  if (has_password && !this->require_password_)
    return Result::text(400, "This device has no require_password; send no password");
  if (this->require_password_ && password.empty())
    return Result::text(400, "This device has require_password; send {\"password\": \"...\"}");
  const std::string *key_password = this->require_password_ ? &password : nullptr;

  std::string error;
  switch (this->state_) {
    case State::PENDING: {
      std::string payload = serialize_key(this->key_);
      ScopedWipe<std::string> wipe_payload{payload};
      // The first activation decides the password. There is no
      // confirmation: a mistyped one locks the stored key away until /wipe.
      if (!this->store_.store(payload, error, key_password, this->pbkdf2_iterations_)) {
        this->set_last_error_(error);
        return {500, "text/plain", error};
      }
      if (this->stores_plaintext_key_in_plaintext_nvs_())
        ESP_LOGW(TAG, "Key stored in plaintext while NVS is not encrypted");
      ESP_LOGI(TAG, "Activated: key stored");
      this->set_state_(State::ACTIVE);
      return Result::text(200, "Key stored and active.");
    }
    case State::LOCKED:
      switch (this->load_stored_key_(error, key_password)) {
        case KeyStore::LoadResult::OK:
          this->auth_result(Secret::PASSWORD, true);
          break;
        case KeyStore::LoadResult::WRONG_PASSWORD:
          ESP_LOGW(TAG, "%s: wrong password", source);
          this->auth_result(Secret::PASSWORD, false);
          this->fire_(this->auth_failure_callback_, std::string(source));
          return Result::text(401, "Wrong password");
        default:
          this->set_last_error_("Cannot activate: " + error);
          return {500, "text/plain", error};
      }
      ESP_LOGI(TAG, "Activated: stored key loaded");
      this->set_state_(State::ACTIVE);
      return Result::text(200, "Activated.");
    default:
      break;
  }
  return Result::text(500, "Unknown state");
}

Result NkpuServer::deactivate() {
  LockGuard guard(this->lock_);
  this->deactivate_("manual");
  return Result::text(200, "Deactivated.");
}

void NkpuServer::deactivate_(const char *reason) {
  if (this->state_ != State::ACTIVE && this->state_ != State::PENDING)
    return;
  ESP_LOGI(TAG, "Deactivating (%s)", reason);
  this->fire_(this->deactivate_callback_, std::string(reason));
  bool stored = this->state_ == State::ACTIVE && this->key_storage_ == KeyStorage::NVS;
  this->clear_key_();
  this->set_state_(stored ? State::LOCKED : State::UNPROVISIONED);
}

Result NkpuServer::wipe() {
  LockGuard guard(this->lock_);
  bool had_keys = this->state_ == State::ACTIVE || this->state_ == State::PENDING ||
                  (this->key_storage_ == KeyStorage::NVS && this->store_.exists());
  if (had_keys) {
    ESP_LOGI(TAG, "Wiping");
    this->fire_(this->deactivate_callback_, std::string("wipe"));
  }
  this->clear_key_();
  if (this->key_storage_ == KeyStorage::NVS) {
    std::string error;
    if (!this->store_.erase(error)) {
      this->set_last_error_(error);
      this->set_state_(this->store_.exists() ? State::LOCKED : State::UNPROVISIONED);
      return {500, "text/plain", error};
    }
  }
  this->set_state_(State::UNPROVISIONED);
  return Result::text(200, "Wiped.");
}

Result NkpuServer::status(bool detailed) {
  LockGuard guard(this->lock_);
  JsonDocument doc;
  doc["state"] = state_to_string(this->state_);
  if (detailed) {
    doc["key_storage"] = this->key_storage_ == KeyStorage::RAM ? "ram" : "nvs";
    doc["require_password"] = this->require_password_;
    doc["flash_encryption"] = esp_efuse_is_flash_encryption_enabled();
    doc["nvs_encryption"] = this->store_.is_encrypted();
    doc["admin_token"] = this->has_admin_token();

    // Public facts only: never the private part.
    if (this->key_loaded_ && (this->state_ == State::ACTIVE || this->state_ == State::PENDING)) {
      KeyInfo info = key_info(this->key_);
      doc["key"]["bits"] = static_cast<int>(info.bits);
      doc["key"]["modulus_sha1"] = info.sha1_fingerprint;
    }

    if (this->state_ == State::ACTIVE)
      doc["active_since_s"] = (millis() - this->active_since_ms_) / 1000;
    else
      doc["active_since_s"] = nullptr;

    uint32_t auth_failure_count;
    {
      LockGuard auth_guard(this->auth_lock_);
      doc["auth_failures"] = this->token_backoff_.failures + this->password_backoff_.failures;
      uint32_t now = millis();
      uint32_t blocked =
          std::max(this->blocked_ms_(this->token_backoff_, now), this->blocked_ms_(this->password_backoff_, now));
      doc["lockout_remaining_s"] = (blocked + 999) / 1000;
      auth_failure_count = this->auth_failure_count_;
    }

    JsonObject counters = doc["counters"].to<JsonObject>();
    counters["activation"] = this->activation_count_.load();
    counters["unlock"] = this->unlock_count_.load();
    counters["unlock_failure"] = this->unlock_failure_count_.load();
    counters["ignored"] = this->ignored_count_.load();
    counters["auth_failure"] = auth_failure_count;
  }

  Result result{200, "application/json", {}};
  serializeJson(doc, result.body);
  return result;
}

void NkpuServer::clear_key_() {
  rsa_free_context(this->rsa_ctx_);
  this->rsa_ctx_ = nullptr;
  if (!this->key_loaded_)
    return;
  // ~NkpuKey() cannot run (the object lives with the component), so zero
  // the private exponent here.
  mbedtls_platform_zeroize(&this->key_, sizeof(this->key_));
  this->key_loaded_ = false;
  ESP_LOGI(TAG, "Key cleared from RAM");
}

void NkpuServer::set_last_error_(const std::string &error) {
  ESP_LOGW(TAG, "%s", error.c_str());
  {
    LockGuard guard(this->info_lock_);
    this->last_error_ = error;
  }
  this->schedule_publish_();
}

void NkpuServer::schedule_publish_() {
  this->defer("publish", [this]() { this->publish_(); });
}

void NkpuServer::publish_() {
  State state = this->state_;
#ifdef USE_BINARY_SENSOR
  if (this->active_binary_sensor_ != nullptr)
    this->active_binary_sensor_->publish_state(state == State::ACTIVE);
#endif
#ifdef USE_SENSOR
  // Counters start from zero at every boot, as total_increasing sensors.
  if (this->unlock_count_sensor_ != nullptr)
    this->unlock_count_sensor_->publish_state(this->unlock_count_);
  if (this->unlock_failure_count_sensor_ != nullptr)
    this->unlock_failure_count_sensor_->publish_state(this->unlock_failure_count_);
  if (this->ignored_count_sensor_ != nullptr)
    this->ignored_count_sensor_->publish_state(this->ignored_count_);
  if (this->auth_failure_count_sensor_ != nullptr)
    this->auth_failure_count_sensor_->publish_state(this->auth_failure_count_);
#endif
#ifdef USE_TEXT_SENSOR
  if (this->state_text_sensor_ != nullptr)
    this->state_text_sensor_->publish_state(state_to_string(state));
  if (this->last_error_text_sensor_ != nullptr) {
    std::string error;
    {
      LockGuard guard(this->info_lock_);
      error = this->last_error_;
    }
    if (!this->last_error_text_sensor_->has_state() || this->last_error_text_sensor_->get_state() != error)
      this->last_error_text_sensor_->publish_state(error);
  }
  if (this->last_client_text_sensor_ != nullptr) {
    std::string client;
    {
      LockGuard guard(this->lock_);
      client = this->last_client_;
    }
    if (!client.empty())
      this->last_client_text_sensor_->publish_state(client);
  }
#endif
}

void NkpuServer::set_state_(State state) {
  if (state == this->state_)
    return;
  ESP_LOGI(TAG, "State: %s -> %s", state_to_string(this->state_), state_to_string(state));
  this->state_ = state;
  if (this->setup_done_) {
    this->fire_(this->state_callback_, std::string(state_to_string(state)));
    this->schedule_publish_();
  }
  if (state == State::ACTIVE) {
    this->activation_count_++;
    this->active_since_ms_ = millis();
  }
}

// --- The DHCP listeners ---

namespace {

/// The DHCP ports. Not a DHCP server: only packets carrying a BITLOCKER key
/// package are answered (see nkpu_protocol).
constexpr uint16_t DHCPV4_PORT = 67;
constexpr uint16_t DHCPV4_REPLY_PORT = 68;
constexpr uint16_t DHCPV6_PORT = 547;
constexpr uint16_t DHCPV6_REPLY_PORT = 546;

/// Formats an IPv4 or IPv6 address for the log and the entities.
std::string format_ip(const ip_addr_t *addr) {
  char buf[48] = {};
#if LWIP_IPV6
  if (IP_IS_V6(addr)) {
    inet_ntop(AF_INET6, ip_2_ip6(addr), buf, sizeof(buf));
    return buf;
  }
#endif
  inet_ntop(AF_INET, ip_2_ip4(addr), buf, sizeof(buf));
  return buf;
}

}  // namespace

bool NkpuServer::start_listeners_() {
  // The raw lwIP API needs the TCPIP core lock (CONFIG_LWIP_TCPIP_CORE_LOCKING):
  // setup() runs in the ESPHome task, not the tcpip thread, and udp_new()
  // asserts without the lock. ESP_LOG stays outside it -- a blocking UART
  // write must not stall the whole network stack while the lock is held.
  bool v4_new_ok = false;
  err_t err_v4 = ERR_OK;
  err_t err_v6 = ERR_OK;

  LOCK_TCPIP_CORE();
  // IPv4: BOOTPS. lwIP's UDP pcb accepts broadcasts to 67 on any interface.
  this->pcb_v4_ = udp_new();
  v4_new_ok = this->pcb_v4_ != nullptr;
  if (v4_new_ok) {
    err_v4 = udp_bind(this->pcb_v4_, IP_ADDR_ANY, DHCPV4_PORT);
    if (err_v4 == ERR_OK) {
      udp_recv(this->pcb_v4_, &NkpuServer::udp_recv_, this);
    } else {
      udp_remove(this->pcb_v4_);
      this->pcb_v4_ = nullptr;
    }
  }
#if LWIP_IPV6
  if (v4_new_ok && err_v4 == ERR_OK) {
    // IPv6: DHCPv6 on the any-address. JNKPU joins ff02::1:2 per interface;
    // lwIP makes that awkward, so this listens for what reaches the port
    // (see the README's limitations).
    this->pcb_v6_ = udp_new_ip_type(IPADDR_TYPE_V6);
    if (this->pcb_v6_ != nullptr) {
      err_v6 = udp_bind(this->pcb_v6_, IP6_ADDR_ANY, DHCPV6_PORT);
      if (err_v6 == ERR_OK) {
        udp_recv(this->pcb_v6_, &NkpuServer::udp_recv_, this);
      } else {
        udp_remove(this->pcb_v6_);
        this->pcb_v6_ = nullptr;
      }
    }
  }
#endif
  UNLOCK_TCPIP_CORE();

  if (!v4_new_ok) {
    ESP_LOGE(TAG, "udp_new failed (IPv4)");
    return false;
  }
  if (err_v4 != ERR_OK) {
    ESP_LOGE(TAG, "udp_bind :67 failed: %d", err_v4);
    return false;
  }
  ESP_LOGI(TAG, "Listening for DHCPv4/BOOTP on UDP %u", DHCPV4_PORT);

#if LWIP_IPV6
  if (this->pcb_v6_ == nullptr) {
    ESP_LOGE(TAG, "udp_new_ip_type failed (IPv6)");
    return true;  // IPv4 works on its own, like JNKPU's non-strict mode
  }
  if (err_v6 != ERR_OK) {
    ESP_LOGW(TAG, "udp_bind :547 failed: %d (IPv6 listener off)", err_v6);
    return true;
  }
  ESP_LOGI(TAG, "Listening for DHCPv6 on UDP %u", DHCPV6_PORT);
#endif
  return true;
}

void NkpuServer::stop_listeners_() {
  // Raw lwIP API: needs the TCPIP core lock (see start_listeners_).
  LOCK_TCPIP_CORE();
  if (this->pcb_v4_ != nullptr) {
    udp_recv(this->pcb_v4_, nullptr, nullptr);
    udp_remove(this->pcb_v4_);
    this->pcb_v4_ = nullptr;
  }
#if LWIP_IPV6
  if (this->pcb_v6_ != nullptr) {
    udp_recv(this->pcb_v6_, nullptr, nullptr);
    udp_remove(this->pcb_v6_);
    this->pcb_v6_ = nullptr;
  }
#endif
  UNLOCK_TCPIP_CORE();
}

void NkpuServer::udp_recv_(void *arg, struct udp_pcb *pcb, struct pbuf *pbuf, const ip_addr_t *addr, uint16_t port) {
  static_cast<NkpuServer *>(arg)->process_packet_(pbuf, addr);
}

/// One enqueued unlock. A FreeRTOS queue memcpy's raw bytes, so the item
/// must not own heap: the request bytes live in a fixed buffer. Both sides
/// are ciphertext -- nothing secret crosses the queue.
struct NkpuServer::UnlockRequest {
  static constexpr size_t MAX_PACKET = 1024;
  uint16_t len{0};
  uint8_t packet[MAX_PACKET];
  ip_addr_t addr{};
};

void NkpuServer::process_packet_(struct pbuf *pbuf, const ip_addr_t *addr) {
  // Runs in lwIP's receive context -- observed as the tcpip thread. The
  // unlock must not happen here: RSA-2048 takes seconds, and send_reply_'s
  // BSD sockets deadlock on the non-recursive TCPIP core lock from this
  // context (the socket calls take the lock the receive path already
  // holds). So this does the cheap checks and the parse, enqueues the
  // request, and returns; the nkpu_unlock task runs the pipeline. The pbuf
  // is freed here, whatever happens.
  std::unique_ptr<struct pbuf, decltype(&pbuf_free)> guard(pbuf, &pbuf_free);
  if (pbuf->tot_len < 64 || pbuf->tot_len > UnlockRequest::MAX_PACKET) {
    this->ignored_count_++;
    return;
  }

  // Flatten into one buffer; NKPU packets are small.
  std::vector<uint8_t> packet(pbuf->tot_len);
  uint16_t offset = 0;
  for (struct pbuf *p = pbuf; p != nullptr; p = p->next) {
    if (offset + p->len > packet.size())
      break;
    memcpy(packet.data() + offset, p->payload, p->len);
    offset += p->len;
  }
  packet.resize(offset);

  const bool is_v6 = IP_IS_V6(addr);
  if (is_v6 && packet[0] != 11) {  // not an Information-request
    this->ignored_count_++;
    return;
  }

  // Is there an NKPU payload? The worker re-parses from the copied bytes.
  std::vector<uint8_t> adm;
  if (is_v6) {
    adm = dhcpv6_get_payload(packet.data(), packet.size());
  } else {
    Dhcpv4Payload p = dhcpv4_get_payload(packet.data(), packet.size());
    if (p.complete)
      adm.assign(p.adm.begin(), p.adm.end());
  }
  if (adm.empty()) {
    // We are not a DHCP server: this packet is not for us.
    this->ignored_count_++;
    this->schedule_publish_();
    return;
  }

  if (this->unlock_queue_ == nullptr) {
    // The worker died or never started; xQueueSend() on a null handle aborts.
    ESP_LOGW(TAG, "No unlock worker; dropped a request from %s", format_ip(addr).c_str());
    return;
  }
  UnlockRequest request;
  request.len = static_cast<uint16_t>(packet.size());
  memcpy(request.packet, packet.data(), packet.size());
  request.addr = *addr;
  if (xQueueSend(static_cast<QueueHandle_t>(this->unlock_queue_), &request, 0) != pdTRUE)
    ESP_LOGW(TAG, "Unlock queue full; dropped a request from %s", format_ip(addr).c_str());
}

bool NkpuServer::start_unlock_worker_() {
  this->unlock_queue_ = xQueueCreate(4, sizeof(UnlockRequest));
  if (this->unlock_queue_ == nullptr) {
    ESP_LOGE(TAG, "Cannot create the unlock queue");
    return false;
  }
  // 10 KB: RSA-2048 measured ~6 KB of stack on the C3, plus the reply path.
  // Priority 5, like the activation task: below the network tasks, so the
  // RSA never starves Wi-Fi or lwIP. The task is a daemon for the app's
  // lifetime; the component is not destroyed while it runs.
  static constexpr UBaseType_t PRIORITY = 5;
#if CONFIG_FREERTOS_UNICORE
  const BaseType_t core = tskNO_AFFINITY;
#else
  const BaseType_t core = 0;
#endif
  if (xTaskCreatePinnedToCore(&NkpuServer::unlock_worker_, "nkpu_unlock", 10240, this, PRIORITY, nullptr, core) !=
      pdPASS) {
    ESP_LOGE(TAG, "Cannot start the unlock worker");
    vQueueDelete(static_cast<QueueHandle_t>(this->unlock_queue_));
    this->unlock_queue_ = nullptr;
    return false;
  }
  return true;
}

void NkpuServer::unlock_worker_(void *arg) {
  NkpuServer *self = static_cast<NkpuServer *>(arg);
  for (;;) {
    UnlockRequest request;
    if (xQueueReceive(static_cast<QueueHandle_t>(self->unlock_queue_), &request, portMAX_DELAY) == pdTRUE)
      self->process_unlock_(request);
  }
}

void NkpuServer::process_unlock_(const UnlockRequest &request) {
  std::vector<uint8_t> packet(request.packet, request.packet + request.len);
  const bool is_v6 = IP_IS_V6(&request.addr);

  std::vector<uint8_t> adm;
  if (is_v6) {
    adm = dhcpv6_get_payload(packet.data(), packet.size());
  } else {
    Dhcpv4Payload p = dhcpv4_get_payload(packet.data(), packet.size());
    if (p.complete)
      adm.assign(p.adm.begin(), p.adm.end());
  }
  if (adm.empty()) {
    // The producer filters these; a packet that parses one way there and
    // another here would be a bug. Count it and move on.
    this->ignored_count_++;
    this->schedule_publish_();
    return;
  }

  std::string client = format_ip(&request.addr);
  {
    LockGuard guard(this->lock_);
    this->last_client_ = client;
  }
  this->schedule_publish_();

  // Not active: a client is waiting to be unlocked. on_rejected says so;
  if (this->state_ != State::ACTIVE) {
    this->fire_(this->rejected_callback_, std::string(is_v6 ? "dhcpv6" : "dhcpv4"),
                std::string(state_to_string(this->state_)));
    return;
  }

  // The JNKPU pipeline: RSA-decrypt CK+SK, header the CK, AES-CCM encrypt
  // it under SK, move the MAC to the front. Failures are per-packet, like
  // JNKPU's UnlockException: the unlock stops, the worker carries on.
  {
    LockGuard guard(this->lock_);
    if (!this->key_loaded_) {
      this->fire_(this->rejected_callback_, client, std::string("unprovisioned"));
      return;
    }

    std::vector<uint8_t> plain;
    uint32_t decrypt_ms = millis();
    const int decrypt_ret = rsa_pkcs1_decrypt(this->rsa_ctx_, adm.data(), adm.size(), plain);
    ESP_LOGI(TAG, "Unlock RSA decrypt took %u ms", static_cast<unsigned>(millis() - decrypt_ms));
    if (decrypt_ret != 0) {
      this->unlock_failed_(client);
      return;
    }
    ScopedWipe<std::vector<uint8_t>> wipe_plain{plain};

    const uint8_t *ck = plain.data();
    const uint8_t *sk = plain.data() + 32;

    // The BitLocker-specific 12-byte header in front of CK (erratum 1).
    static constexpr uint8_t CK_HEADER[12] = {
        0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x20, 0x00, 0x00};
    std::vector<uint8_t> headered_ck;
    headered_ck.reserve(44);
    headered_ck.insert(headered_ck.end(), CK_HEADER, CK_HEADER + sizeof(CK_HEADER));
    headered_ck.insert(headered_ck.end(), ck, ck + 32);

    std::vector<uint8_t> ccm_out;
    if (aes_ccm_encrypt(sk, headered_ck.data(), headered_ck.size(), ccm_out) != 0) {
      this->unlock_failed_(client);
      return;
    }
    // MAC first, then ciphertext (erratum 3).
    std::vector<uint8_t> reordered;
    reorder_mac(ccm_out, reordered);

    // The protocol-specific reply packet, cloning the request's headers.
    std::vector<uint8_t> reply;
    if (is_v6) {
      reply = dhcpv6_construct_payload(reordered.data(), reordered.size(), packet.data(), packet.size());
    } else {
      reply = dhcpv4_construct_payload(reordered.data(), reordered.size(), packet.data(), packet.size());
    }
    if (reply.empty()) {
      this->unlock_failed_(client);
      return;
    }

    // Send it to the client on the protocol's reply port (68 / 546). The
    // worker task holds no lwIP lock, so the BSD sockets lock cleanly.
    int ret;
    if (is_v6) {
      // The IPv6 send path is not wired up yet; see the README.
      ESP_LOGW(TAG, "Unlock for %s: IPv6 replies are not supported yet", client.c_str());
      ret = -1;
    } else {
      ret = this->send_reply_(DHCPV4_REPLY_PORT, reply, ip_2_ip4(&request.addr));
    }
    if (ret == 0) {
      this->unlock_count_++;
      ESP_LOGI(TAG, "Sent unlock packet to %s", client.c_str());
      this->fire_(this->unlock_callback_, client, true);
    } else {
      ESP_LOGW(TAG, "Unlock failed for %s: send failed (%d)", client.c_str(), ret);
      this->unlock_failed_(client);
    }
  }
  this->schedule_publish_();
}

void NkpuServer::unlock_failed_(const std::string &client) {
  this->unlock_failure_count_++;
  ESP_LOGW(TAG, "Unlock failed for %s", client.c_str());
  this->fire_(this->unlock_callback_, client, false);
}

int NkpuServer::send_reply_(uint16_t port, const std::vector<uint8_t> &reply, const ip4_addr_t *dest) {
  int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd < 0)
    return -1;
  // Bind to the reply port so the packet looks like it comes from the DHCP
  // server's port, like a real unlock server.
  struct sockaddr_in sa {};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(port);
  sa.sin_addr.s_addr = INADDR_ANY;
  bind(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa));

  struct sockaddr_in to {};
  to.sin_family = AF_INET;
  to.sin_port = htons(port);
  to.sin_addr.s_addr = dest->addr;
  int ret = sendto(fd, reply.data(), reply.size(), 0, reinterpret_cast<struct sockaddr *>(&to), sizeof(to));
  int saved = errno;
  close(fd);
  errno = saved;
  return ret < 0 ? -saved : 0;
}

// --- Activation task, as in esp32-tang ---

/// One activation, run in its own task.
struct NkpuServer::ActivateJob {
  NkpuServer *server;
  std::string password;
  bool has_password;
  const char *source;
  bool check_backoff;
  SemaphoreHandle_t done{nullptr};
  Result result{500, "text/plain", "Activation did not run"};
};

bool NkpuServer::start_activation_(ActivateJob *job, const std::string *password) {
  if (password != nullptr) {
    job->password.reserve(password->size());
    job->password = *password;
  }
  // 8 KB, priority 5 on core 0, as measured in esp32-tang.
  static constexpr UBaseType_t PRIORITY = 5;
#if CONFIG_FREERTOS_UNICORE
  const BaseType_t core = tskNO_AFFINITY;
#else
  const BaseType_t core = 0;
#endif
  if (xTaskCreatePinnedToCore(&NkpuServer::activate_task_, "nkpu_activate", 8192, job, PRIORITY, nullptr, core) ==
      pdPASS)
    return true;
  ESP_LOGE(TAG, "%s: cannot start the activation task", job->source);
  nkpu_server::wipe(job->password);
  this->activation_running_ = false;
  return false;
}

Result NkpuServer::run_activation_(const std::string &password, bool has_password, const char *source) {
  if (this->activation_running_.exchange(true))
    return Result::text(409, "An activation is already running.");
  // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
  auto *job = new ActivateJob{this, {}, has_password, source, false, xSemaphoreCreateBinary()};
  Result result = Result::text(500, "Cannot start the activation");
  if (job->done != nullptr && this->start_activation_(job, &password)) {
    xSemaphoreTake(job->done, portMAX_DELAY);
    result = std::move(job->result);
  } else if (job->done == nullptr) {
    this->activation_running_ = false;
  }
  if (job->done != nullptr)
    vSemaphoreDelete(job->done);
  delete job;  // NOLINT(cppcoreguidelines-owning-memory)
  return result;
}

void NkpuServer::activate_in_background(const std::string *password) {
  static const char *const SOURCE = "nkpu_server.activate";
  if (this->activation_running_.exchange(true)) {
    ESP_LOGW(TAG, "%s: an activation is already running", SOURCE);
    return;
  }
  // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
  auto *job = new ActivateJob{this, {}, password != nullptr, SOURCE, true};
  if (!this->start_activation_(job, password)) {
    vSemaphoreDelete(job->done);
    delete job;  // NOLINT(cppcoreguidelines-owning-memory)
  }
}

void NkpuServer::activate_task_(void *arg) {
  auto *job = static_cast<ActivateJob *>(arg);
  NkpuServer *server = job->server;
  {
    ScopedWipe<std::string> wipe_password{job->password};
    uint32_t blocked_ms =
        job->check_backoff && server->require_password_ ? server->auth_blocked_ms(false, true) : 0;
    if (blocked_ms != 0) {
      ESP_LOGW(TAG, "%s: refused by auth backoff for %" PRIu32 " s", job->source, (blocked_ms + 999) / 1000);
      server->defer([server, source = std::string(job->source)]() {
        server->auth_failure_callback_.call(source);
      });
    } else {
      job->result = server->activate_(job->password, job->has_password, job->source);
      if (job->done == nullptr)
        ESP_LOGI(TAG, "%s -> %d: %s", job->source, job->result.status, job->result.body.c_str());
    }
  }
  server->activation_running_ = false;
  if (job->done != nullptr) {
    xSemaphoreGive(job->done);
  } else {
    delete job;  // NOLINT(cppcoreguidelines-owning-memory)
  }
  vTaskDelete(nullptr);
}

}  // namespace esphome::nkpu_server