#pragma once

#include <atomic>
#include <string>
#include <utility>
#include <vector>

#include <lwip/ip_addr.h>

#include "esphome/components/web_server_base/web_server_base.h"

#include "esphome/core/component.h"
#include "esphome/core/helpers.h"
#include "esphome/core/optional.h"
#ifdef USE_BINARY_SENSOR
#include "esphome/components/binary_sensor/binary_sensor.h"
#endif
#ifdef USE_SENSOR
#include "esphome/components/sensor/sensor.h"
#endif
#ifdef USE_TEXT_SENSOR
#include "esphome/components/text_sensor/text_sensor.h"
#endif

#include "http_handler.h"
#include "key_store.h"
#include "nkpu_crypto.h"

// The listeners hold lwIP UDP control blocks; nkpu_server.cpp includes
// <lwip/udp.h> for the real definitions. Declaring the tags at global scope
// here stops the namespace below from inventing its own udp_pcb/pbuf types.
struct udp_pcb;
struct pbuf;

namespace esphome::nkpu_server {

enum class KeyStorage : uint8_t { RAM, NVS };

enum class State : uint8_t { UNPROVISIONED, PENDING, LOCKED, ACTIVE };

const char *state_to_string(State state);

/// Which secret a request checks, for the auth backoff.
enum class Secret : uint8_t { TOKEN, PASSWORD };

/// Owns the key and the state machine, and runs the two DHCP listeners. The
/// unlock pipeline is the one from JNKPU's listener.rs: extract the ADM,
/// RSA-decrypt into CK+SK, header CK, AES-CCM encrypt under SK, reorder the
/// MAC, build the reply packet, send it back to the client's DHCP port.
class NkpuServer : public Component {
 public:
  explicit NkpuServer(web_server_base::WebServerBase *base) : base_(base), handler_(this) {}

  ~NkpuServer();

  void setup() override;
  void dump_config() override;
  float get_setup_priority() const override;

  void set_key_storage(KeyStorage key_storage) { this->key_storage_ = key_storage; }
  void set_require_password(bool require_password) { this->require_password_ = require_password; }
  void set_pbkdf2_iterations(uint32_t iterations) { this->pbkdf2_iterations_ = iterations; }
  void set_admin_token(const char *admin_token) { this->admin_token_ = admin_token; }
  void set_auth_backoff(uint8_t max_failures, uint32_t lockout_ms) {
    this->max_failures_ = max_failures;
    this->lockout_ms_ = lockout_ms;
  }

  KeyStorage get_key_storage() const { return this->key_storage_; }
  /// Safe from any task; for conditions.
  State get_state() const { return this->state_; }
  bool get_require_password() const { return this->require_password_; }
  bool has_admin_token() const { return this->admin_token_ != nullptr; }
  /// Constant-time check of an `Authorization` header against `admin_token`.
  bool check_token(const optional<std::string> &authorization) const;

  /// Auth backoff, as in esp32-tang.
  uint32_t auth_blocked_ms(bool token, bool password);
  void auth_result(Secret secret, bool ok);

  // Management operations, called from the httpd task or the actions.
  Result provision(const std::vector<uint8_t> &body);
  Result activate(const std::vector<uint8_t> &body);
  Result deactivate();
  Result wipe();
  Result status(bool detailed);

  /// nkpu_server.activate: runs the activation in its own task, so PBKDF2
  /// neither blocks the main loop nor needs the small httpd stack.
  void activate_in_background(const std::string *password);

  // Entities. They are published on the main loop.
#ifdef USE_BINARY_SENSOR
  void set_active_binary_sensor(binary_sensor::BinarySensor *s) { this->active_binary_sensor_ = s; }
#endif
#ifdef USE_SENSOR
  void set_unlock_count_sensor(sensor::Sensor *s) { this->unlock_count_sensor_ = s; }
  void set_unlock_failure_count_sensor(sensor::Sensor *s) { this->unlock_failure_count_sensor_ = s; }
  void set_ignored_count_sensor(sensor::Sensor *s) { this->ignored_count_sensor_ = s; }
  void set_auth_failure_count_sensor(sensor::Sensor *s) { this->auth_failure_count_sensor_ = s; }
#endif
#ifdef USE_TEXT_SENSOR
  void set_state_text_sensor(text_sensor::TextSensor *s) { this->state_text_sensor_ = s; }
  void set_last_error_text_sensor(text_sensor::TextSensor *s) { this->last_error_text_sensor_ = s; }
  void set_last_client_text_sensor(text_sensor::TextSensor *s) { this->last_client_text_sensor_ = s; }
#endif

  // Triggers. The callbacks run on the main loop.
  template<typename F> void add_on_activate_callback(F &&f) { this->activate_callback_.add(std::forward<F>(f)); }
  template<typename F> void add_on_deactivate_callback(F &&f) { this->deactivate_callback_.add(std::forward<F>(f)); }
  template<typename F> void add_on_state_change_callback(F &&f) { this->state_callback_.add(std::forward<F>(f)); }
  template<typename F> void add_on_unlock_callback(F &&f) { this->unlock_callback_.add(std::forward<F>(f)); }
  template<typename F> void add_on_auth_failure_callback(F &&f) {
    this->auth_failure_callback_.add(std::forward<F>(f));
  }
  template<typename F> void add_on_rejected_callback(F &&f) { this->rejected_callback_.add(std::forward<F>(f)); }

 protected:
  void load_at_boot_();
  KeyStore::LoadResult load_stored_key_(std::string &error, const std::string *password);
  void clear_key_();
  void set_last_error_(const std::string &error);
  void schedule_publish_();
  void publish_();
  void set_state_(State state);
  void deactivate_(const char *reason);
  bool stores_plaintext_key_in_plaintext_nvs_() const;

  struct Backoff {
    uint8_t failures{0};
    uint32_t last_failure_ms{0};
  };
  uint32_t blocked_ms_(const Backoff &backoff, uint32_t now) const;

  /// Starts the DHCP listeners: UDP 67 for IPv4 and UDP 547 for IPv6.
  bool start_listeners_();
  void stop_listeners_();
  static void udp_recv_(void *arg, struct udp_pcb *pcb, struct pbuf *pbuf, const ip_addr_t *addr, uint16_t port);
  /// A received packet, in lwIP's receive context (the tcpip thread): the
  /// cheap checks and the parse, then enqueue. See start_unlock_worker_().
  void process_packet_(struct pbuf *pbuf, const ip_addr_t *addr);
  struct UnlockRequest;
  /// The unlock pipeline, in the nkpu_unlock task: RSA, CCM, reply, counters.
  void process_unlock_(const UnlockRequest &request);
  static void unlock_worker_(void *arg);
  bool start_unlock_worker_();
  /// Counts a failed unlock and fires on_unlock.
  void unlock_failed_(const std::string &client);
  /// Sends one reply datagram. IPv4 only for now (see the README).
  int send_reply_(uint16_t port, const std::vector<uint8_t> &reply, const ip4_addr_t *dest);

  struct ActivateJob;
  bool start_activation_(ActivateJob *job, const std::string *password);
  Result run_activation_(const std::string &password, bool has_password, const char *source);
  Result activate_(const std::string &password, bool has_password, const char *source);
  Result activate_locked_(const std::string &password, bool has_password, const char *source);
  static void activate_task_(void *arg);

  /// Runs the callbacks on the main loop, with copies of the arguments.
  template<typename... Ts, typename... As> void fire_(CallbackManager<void(Ts...)> &callbacks, As &&...args) {
    this->defer([&callbacks, args...]() { callbacks.call(args...); });
  }

  web_server_base::WebServerBase *base_;
  HttpHandler handler_;
  KeyStorage key_storage_{KeyStorage::RAM};
  bool require_password_{false};
  uint32_t pbkdf2_iterations_{20000};
  const char *admin_token_{nullptr};
  uint8_t max_failures_{5};
  uint32_t lockout_ms_{5 * 60 * 1000};

  Mutex lock_;
  std::atomic<State> state_{State::UNPROVISIONED};
  std::atomic<bool> activation_running_{false};
  bool setup_done_{false};
  NkpuKey key_{};
  bool key_loaded_{false};
  /// The RSA context derived from key_ at provision, activation or boot
  /// load: the unlock worker decrypts with it instead of re-deriving the
  /// prime factorisation per packet. Freed with the key in clear_key_();
  /// the worker holds lock_ across the pipeline, so nothing else needs
  /// synchronising around it.
  RsaContext *rsa_ctx_{nullptr};
  KeyStore store_;
  std::string last_error_;
  mutable Mutex info_lock_;

  // The listeners. RSA does not run here: the tcpip thread must stay free,
  // and its core lock makes the socket send in send_reply_ deadlock from
  // the receive context.
  struct udp_pcb *pcb_v4_{nullptr};
  struct udp_pcb *pcb_v6_{nullptr};
  void *unlock_queue_{nullptr};

  std::string last_client_;
  uint32_t active_since_ms_{0};
  // Atomic, so the main loop reads them without the lock.
  std::atomic<uint32_t> activation_count_{0};
  std::atomic<uint32_t> unlock_count_{0};
  std::atomic<uint32_t> unlock_failure_count_{0};
  std::atomic<uint32_t> ignored_count_{0};

  mutable Mutex auth_lock_;
  Backoff token_backoff_;
  Backoff password_backoff_;
  std::atomic<uint32_t> auth_failure_count_{0};

#ifdef USE_BINARY_SENSOR
  binary_sensor::BinarySensor *active_binary_sensor_{nullptr};
#endif
#ifdef USE_SENSOR
  sensor::Sensor *unlock_count_sensor_{nullptr};
  sensor::Sensor *unlock_failure_count_sensor_{nullptr};
  sensor::Sensor *ignored_count_sensor_{nullptr};
  sensor::Sensor *auth_failure_count_sensor_{nullptr};
#endif
#ifdef USE_TEXT_SENSOR
  text_sensor::TextSensor *state_text_sensor_{nullptr};
  text_sensor::TextSensor *last_error_text_sensor_{nullptr};
  text_sensor::TextSensor *last_client_text_sensor_{nullptr};
#endif

  CallbackManager<void(bool)> activate_callback_;
  CallbackManager<void(const std::string &)> deactivate_callback_;
  CallbackManager<void(const std::string &)> state_callback_;
  CallbackManager<void(const std::string &, bool)> unlock_callback_;
  CallbackManager<void(const std::string &)> auth_failure_callback_;
  CallbackManager<void(const std::string &, const std::string &)> rejected_callback_;
};

}  // namespace esphome::nkpu_server