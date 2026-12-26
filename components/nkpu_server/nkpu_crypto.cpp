#include "nkpu_crypto.h"

#include <algorithm>
#include <cstring>
#include <memory>

#include <esp_heap_caps.h>
#include <esp_random.h>
// mbedTLS 4 (ESP-IDF 6) moved the legacy crypto headers under
// mbedtls/private/ and gates their declarations: MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
// for the MPI functions, MBEDTLS_ALLOW_PRIVATE_ACCESS for the rsa_context
// members. Define both before any mbedtls include, in every translation unit
// that touches the legacy API, so the declaration view is uniform.
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include <mbedtls/base64.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/private/ccm.h>
#include <mbedtls/private/rsa.h>

#include "esphome/core/log.h"

namespace esphome::nkpu_server {

static const char *const TAG = "nkpu_server.crypto";

static constexpr size_t KEY_BYTES = 256;  // RSA-2048

// --- Secrets in RAM ---

NkpuKey::~NkpuKey() { mbedtls_platform_zeroize(this->d, sizeof(this->d)); }

void wipe(std::string &s) {
  // capacity() excludes the terminator, which is part of the buffer too.
  mbedtls_platform_zeroize(s.data(), s.capacity() + 1);
  s.clear();
}

void wipe(std::vector<uint8_t> &v) {
  mbedtls_platform_zeroize(v.data(), v.capacity());
  v.clear();
}

void *WipingAllocator::allocate(size_t size) { return malloc(size); }

void WipingAllocator::deallocate(void *ptr) {
  if (ptr == nullptr)
    return;
  // ArduinoJson passes no size; the heap knows the block's.
  mbedtls_platform_zeroize(ptr, heap_caps_get_allocated_size(ptr));
  free(ptr);
}

void *WipingAllocator::reallocate(void *ptr, size_t new_size) {
  // realloc() may move the block and leave the old copy behind unwiped, so
  // move it by hand. On failure the old block stays valid, as with realloc().
  void *moved = malloc(new_size);
  if (moved == nullptr)
    return nullptr;
  if (ptr != nullptr) {
    memcpy(moved, ptr, std::min(heap_caps_get_allocated_size(ptr), new_size));
    this->deallocate(ptr);
  }
  return moved;
}

WipingAllocator *WipingAllocator::instance() {
  static WipingAllocator allocator;
  return &allocator;
}

/// See nkpu_crypto.h: the derived RSA context, opaque to callers. The
/// definition lives here so the header stays free of mbedTLS.
struct RsaContext {
  mbedtls_rsa_context rsa;
};

void rsa_free_context(RsaContext *ctx) {
  if (ctx == nullptr)
    return;
  mbedtls_rsa_free(&ctx->rsa);
  delete ctx;
}

// --- Key parsing ---

namespace {

// The RSA context is initialised without padding; the padding is set
// separately.
inline void rsa_init_v15(mbedtls_rsa_context &rsa) {
  mbedtls_rsa_init(&rsa);
  mbedtls_rsa_set_padding(&rsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_NONE);
}

/// Port of mbedTLS 3.x's mbedtls_rsa_deduce_primes() (library/
/// rsa_alt_helpers.c, Apache-2.0 OR GPL-2.0-or-later), which mbedTLS 4
/// removed. 4.x still demands P, Q, DP, DQ and QP for every private
/// operation - and computes its blinding values from P and Q - while the
/// MS-NKPU key format carries only n, e and d. With K = D*E - 1 = 2^order*T
/// (T odd), the walk a^(2^i*T) + 1 for each small prime a hits a
/// non-trivial gcd with N once 2^i covers one prime factor's order; this is
/// exactly what 3.x's mbedtls_rsa_complete() used to fill in P and Q.
int deduce_primes(const mbedtls_mpi &n, const mbedtls_mpi &e, const mbedtls_mpi &d, mbedtls_mpi &p,
                  mbedtls_mpi &q) {
  static const uint8_t PRIMES[] = {
      2,   3,   5,   7,   11,  13,  17,  19,  23,  29,  31,  37,  41,  43,  47,
      53,  59,  61,  67,  71,  73,  79,  83,  89,  97,  101, 103, 107, 109, 113,
      127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197,
      199, 211, 223, 227, 229, 233, 239, 241, 251};

  int ret = 0;
  uint16_t attempt = 0;
  uint16_t iter = 0;
  uint16_t order = 0;
  mbedtls_mpi t;      /* largest odd divisor of D*E - 1 */
  mbedtls_mpi k;      /* current candidate */
  mbedtls_mpi rr;     /* exp_mod scratch, where 3.x reused Q */
  mbedtls_mpi eight;
  mbedtls_mpi_init(&t);
  mbedtls_mpi_init(&k);
  mbedtls_mpi_init(&rr);
  mbedtls_mpi_init(&eight);

  if (mbedtls_mpi_cmp_int(&n, 0) <= 0 || mbedtls_mpi_cmp_int(&d, 1) <= 0 ||
      mbedtls_mpi_cmp_mpi(&d, &n) >= 0 || mbedtls_mpi_cmp_int(&e, 1) <= 0 ||
      mbedtls_mpi_cmp_mpi(&e, &n) >= 0) {
    ret = MBEDTLS_ERR_MPI_BAD_INPUT_DATA;
    goto cleanup;
  }

  // T := D*E - 1, then its largest odd divisor.
  ret = mbedtls_mpi_mul_mpi(&t, &d, &e);
  if (ret == 0)
    ret = mbedtls_mpi_sub_int(&t, &t, 1);
  if (ret != 0)
    goto cleanup;

  order = static_cast<uint16_t>(mbedtls_mpi_lsb(&t));
  if (order == 0) {
    ret = MBEDTLS_ERR_MPI_BAD_INPUT_DATA;
    goto cleanup;
  }
  ret = mbedtls_mpi_shift_r(&t, order);
  if (ret != 0)
    goto cleanup;

  // 3.x read N->p[0] to skip 2 when N == 1 mod 8; take a modulo instead so
  // no internal member is touched.
  {
    mbedtls_mpi r;
    mbedtls_mpi_init(&r);
    ret = mbedtls_mpi_lset(&eight, 8);
    if (ret == 0)
      ret = mbedtls_mpi_mod_mpi(&r, &n, &eight);
    if (ret == 0 && mbedtls_mpi_cmp_int(&r, 1) == 0)
      attempt = 1;
    mbedtls_mpi_free(&r);
  }
  if (ret != 0)
    goto cleanup;

  for (; attempt < static_cast<uint16_t>(sizeof(PRIMES)); ++attempt) {
    ret = mbedtls_mpi_lset(&k, PRIMES[attempt]);
    if (ret != 0)
      goto cleanup;

    // p doubles as the gcd scratch, as in 3.x.
    ret = mbedtls_mpi_gcd(&p, &k, &n);
    if (ret != 0)
      goto cleanup;
    if (mbedtls_mpi_cmp_int(&p, 1) != 0)
      continue;

    ret = mbedtls_mpi_exp_mod(&k, &k, &t, &n, &rr);
    if (ret != 0)
      goto cleanup;

    for (iter = 1; iter <= order; ++iter) {
      // Reaching 1 early means there is no point in squaring further.
      if (mbedtls_mpi_cmp_int(&k, 1) == 0)
        break;
      ret = mbedtls_mpi_add_int(&k, &k, 1);
      if (ret == 0)
        ret = mbedtls_mpi_gcd(&p, &k, &n);
      if (ret != 0)
        goto cleanup;
      if (mbedtls_mpi_cmp_int(&p, 1) == 1 && mbedtls_mpi_cmp_mpi(&p, &n) == -1) {
        // Non-trivial divisor found: q := n / p.
        ret = mbedtls_mpi_div_mpi(&q, nullptr, &n, &p);
        goto cleanup;
      }
      ret = mbedtls_mpi_sub_int(&k, &k, 1);
      if (ret == 0)
        ret = mbedtls_mpi_mul_mpi(&k, &k, &k);
      if (ret == 0)
        ret = mbedtls_mpi_mod_mpi(&k, &k, &n);
      if (ret != 0)
        goto cleanup;
    }

    // K must be 1 when (N, D, E) are consistent; otherwise stop early
    // rather than burn time on a hopeless key.
    if (mbedtls_mpi_cmp_int(&k, 1) != 0)
      break;
  }

  ret = MBEDTLS_ERR_MPI_BAD_INPUT_DATA;

cleanup:
  mbedtls_mpi_free(&t);
  mbedtls_mpi_free(&k);
  mbedtls_mpi_free(&rr);
  mbedtls_mpi_free(&eight);
  return ret;
}

/// Fills an rsa_context from raw N/E/D the way 3.x's import()+complete()
/// did: derive P/Q, then DP, DQ and QP, and set len. p and q must be fresh
/// (3.x rejected non-empty outputs); on error their contents are undefined,
/// as in 3.x.
int rsa_fill_context(mbedtls_rsa_context &rsa, const mbedtls_mpi &n, const mbedtls_mpi &e,
                     const mbedtls_mpi &d) {
  int ret = deduce_primes(n, e, d, rsa.P, rsa.Q);
  if (ret != 0)
    return ret;

  mbedtls_mpi p1, q1;
  mbedtls_mpi_init(&p1);
  mbedtls_mpi_init(&q1);
  ret = mbedtls_mpi_sub_int(&p1, &rsa.P, 1);
  if (ret == 0)
    ret = mbedtls_mpi_mod_mpi(&rsa.DP, &d, &p1);
  if (ret == 0)
    ret = mbedtls_mpi_sub_int(&q1, &rsa.Q, 1);
  if (ret == 0)
    ret = mbedtls_mpi_mod_mpi(&rsa.DQ, &d, &q1);
  if (ret == 0)
    ret = mbedtls_mpi_inv_mod(&rsa.QP, &rsa.Q, &rsa.P);
  mbedtls_mpi_free(&p1);
  mbedtls_mpi_free(&q1);
  if (ret != 0)
    return ret;

  ret = mbedtls_mpi_copy(&rsa.N, &n);
  if (ret == 0)
    ret = mbedtls_mpi_copy(&rsa.E, &e);
  if (ret == 0)
    ret = mbedtls_mpi_copy(&rsa.D, &d);
  if (ret == 0)
    rsa.len = mbedtls_mpi_size(&rsa.N);
  return ret;
}

/// Reads a JWK member as a big-endian integer into exactly `len` bytes. The
/// member may be shorter than `len` only when `pad` is set (the `n` of a key
/// whose base64 drops leading zero bytes), in which case it is left-padded
/// with zeros; `d` must be the full size. Accepts the base64url alphabet.
bool read_int_member(JsonObjectConst k, const char *name, uint8_t *out, size_t len, bool pad) {
  JsonVariantConst v = k[name];
  if (!v.is<const char *>())
    return false;
  const char *s = v.as<const char *>();
  size_t s_len = strlen(s);
  // The declared length of the integer: a base64 string of n characters
  // decodes to about 3n/4 bytes; accept any size and place it right-aligned.
  size_t max_decoded = (s_len * 3) / 4 + 3;
  std::vector<uint8_t> buf(max_decoded);
  ScopedWipe<std::vector<uint8_t>> wipe_buf{buf};
  size_t decoded = 0;
  std::string b64;
  ScopedWipe<std::string> wipe_b64{b64};
  b64.reserve(s_len + 3);
  b64.assign(s, s_len);
  for (char &c : b64) {
    if (c == '-')
      c = '+';
    else if (c == '_')
      c = '/';
  }
  while (b64.size() % 4)
    b64 += '=';
  if (mbedtls_base64_decode(buf.data(), max_decoded, &decoded, reinterpret_cast<const unsigned char *>(b64.data()),
                            b64.size()) != 0)
    return false;
  if (decoded > len)
    return false;
  size_t pad_by = pad ? len - decoded : 0;
  if (!pad && decoded != len)
    return false;
  memset(out, 0, len);
  memcpy(out + pad_by, buf.data(), decoded);
  return true;
}

/// mbedtls wants the exponent as an MPI; RSA-2048 with e = 65537 is the only
/// one MS-NKPU works with, but any e up to 2^31 is read generically.
bool read_exponent(JsonVariantConst v, mbedtls_mpi &e) {
  if (v.is<int>() || v.is<unsigned int>() || v.is<long>() || v.is<unsigned long>() || v.is<float>() ||
      v.is<double>()) {
    return mbedtls_mpi_lset(&e, static_cast<int>(v.as<double>())) == 0;
  }
  if (v.is<const char *>()) {
    // Either a decimal string ("65537") or base64.
    const char *s = v.as<const char *>();
    bool all_digits = *s != '\0';
    for (const char *p = s; *p != '\0'; p++) {
      if (*p < '0' || *p > '9') {
        all_digits = false;
        break;
      }
    }
    if (all_digits) {
      uint64_t value = 0;
      for (const char *p = s; *p != '\0'; p++)
        value = value * 10 + static_cast<uint64_t>(*p - '0');
      if (value > 0x7fffffff)
        return false;
      return mbedtls_mpi_lset(&e, static_cast<int>(value)) == 0;
    }
    std::string b64;
    b64.assign(s, strlen(s));
    for (char &c : b64) {
      if (c == '-')
        c = '+';
      else if (c == '_')
        c = '/';
    }
    while (b64.size() % 4)
      b64 += '=';
    uint8_t buf[8] = {};
    size_t decoded = 0;
    if (mbedtls_base64_decode(buf, sizeof(buf), &decoded, reinterpret_cast<const unsigned char *>(b64.data()),
                              b64.size()) != 0)
      return false;
    return mbedtls_mpi_read_binary(&e, buf, sizeof(buf)) == 0;
  }
  return false;
}

}  // namespace

bool parse_key(const char *json, size_t len, NkpuKey &key, std::string &error, RsaContext **out_ctx) {
  // The derived-context slot is replaced unconditionally: whatever it still
  // points to belonged to an earlier key load, and keeping it alive across a
  // re-provision or a wipe would leave private parameters in RAM.
  if (out_ctx != nullptr) {
    rsa_free_context(*out_ctx);
    *out_ctx = nullptr;
  }

  // The document copies every string, "d" included, so it wipes as it frees.
  JsonDocument doc(WipingAllocator::instance());
  if (deserializeJson(doc, json, len)) {
    error = "Invalid JSON";
    return false;
  }

  JsonObjectConst k = doc.as<JsonObjectConst>();
  if (k.isNull()) {
    error = "Not a JSON object";
    return false;
  }

  mbedtls_mpi n, e, d;
  mbedtls_mpi_init(&n);
  mbedtls_mpi_init(&e);
  mbedtls_mpi_init(&d);

  // The public modulus: 256 bytes, right-aligned.
  uint8_t nbuf[KEY_BYTES] = {};
  if (!read_int_member(k, "n", nbuf, KEY_BYTES, true) || mbedtls_mpi_read_binary(&n, nbuf, KEY_BYTES) != 0) {
    error = "'n' is missing or not base64";
    mbedtls_mpi_free(&n);
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&d);
    return false;
  }
  // The public exponent: must be 65537, as every NKPU client uses.
  if (!read_exponent(k["e"], e) || mbedtls_mpi_cmp_int(&e, 65537) != 0) {
    error = "'e' must be 65537";
    mbedtls_mpi_free(&n);
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&d);
    return false;
  }
  // The private exponent: the full 256 bytes (its top bit is set for a
  // 2048-bit key, so an under-length member is wrong).
  uint8_t dbuf[KEY_BYTES] = {};
  if (!read_int_member(k, "d", dbuf, KEY_BYTES, false) || mbedtls_mpi_read_binary(&d, dbuf, KEY_BYTES) != 0) {
    error = "'d' is missing, too short or not base64";
    mbedtls_platform_zeroize(dbuf, sizeof(dbuf));
    mbedtls_platform_zeroize(nbuf, sizeof(nbuf));
    mbedtls_mpi_free(&n);
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&d);
    return false;
  }

  // 2048 bits, or nothing MS-NKPU can carry: the client's ciphertext is
  // sized for exactly 256 bytes.
  if (mbedtls_mpi_bitlen(&n) != 2048 || mbedtls_mpi_size(&n) != KEY_BYTES) {
    error = "The key is not RSA-2048";
    mbedtls_platform_zeroize(dbuf, sizeof(dbuf));
    mbedtls_platform_zeroize(nbuf, sizeof(nbuf));
    mbedtls_mpi_free(&n);
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&d);
    return false;
  }

  // Build the mbedtls key and let it check the pair: d * (e) must recover
  // the modulus, and the private exponent must be a valid size. When the
  // caller asked for the derived context, the checked context is handed over
  // instead of freed: deriving the primes is the expensive part of a key
  // load, and the unlock worker reuses the result for every packet.
  mbedtls_rsa_context scratch;
  RsaContext *derived = nullptr;
  mbedtls_rsa_context *rsa = &scratch;
  if (out_ctx != nullptr) {
    derived = new RsaContext();
    rsa = &derived->rsa;
  }
  rsa_init_v15(*rsa);

  int ret = rsa_fill_context(*rsa, n, e, d);
  if (ret == 0)
    ret = mbedtls_rsa_check_privkey(rsa);
  if (ret != 0) {
    error = "d does not match n/e (key check failed)";
    ESP_LOGD(TAG, "rsa key check failed: -0x%04x", -ret);
  } else {
    memcpy(key.n, nbuf, KEY_BYTES);
    memcpy(key.d, dbuf, KEY_BYTES);
  }

  mbedtls_platform_zeroize(dbuf, sizeof(dbuf));
  mbedtls_platform_zeroize(nbuf, sizeof(nbuf));
  if (derived != nullptr) {
    if (ret == 0) {
      *out_ctx = derived;
    } else {
      rsa_free_context(derived);
    }
  } else {
    mbedtls_rsa_free(&scratch);
  }
  mbedtls_mpi_free(&n);
  mbedtls_mpi_free(&e);
  mbedtls_mpi_free(&d);
  return ret == 0;
}

std::string serialize_key(const NkpuKey &key) {
  JsonDocument doc(WipingAllocator::instance());
  // to<JsonObject>(), not as<JsonObject>(): the document starts out null and
  // as<>() casts without converting, so every assignment below would be a
  // silent no-op and serializeJson() would write the four bytes "null".
  JsonObject k = doc.to<JsonObject>();
  std::string n = base64url(key.n, KEY_BYTES);
  ScopedWipe<std::string> wipe_n{n};
  k["n"] = n;
  k["e"] = 65537;
  std::string d = base64url(key.d, KEY_BYTES);
  ScopedWipe<std::string> wipe_d{d};
  k["d"] = d;

  std::string json;
  json.reserve(measureJson(doc) + 1);
  serializeJson(doc, json);
  return json;
}

std::string base64url(const uint8_t *data, size_t len) {
  size_t out_len = 0;
  mbedtls_base64_encode(nullptr, 0, &out_len, data, len);
  std::string encoded(out_len, '\0');
  if (mbedtls_base64_encode(reinterpret_cast<unsigned char *>(encoded.data()), encoded.size(), &out_len, data,
                            len) != 0)
    return {};
  encoded.resize(out_len);
  std::replace(encoded.begin(), encoded.end(), '+', '-');
  std::replace(encoded.begin(), encoded.end(), '/', '_');
  encoded.erase(std::find(encoded.begin(), encoded.end(), '='), encoded.end());
  return encoded;
}

KeyInfo key_info(const NkpuKey &key) {
  KeyInfo info;
  uint8_t digest[20];
  if (mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), key.n, KEY_BYTES, digest) == 0) {
    static const char HEX[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(40);
    for (uint8_t b : digest) {
      hex += HEX[b >> 4];
      hex += HEX[b & 0xf];
    }
    info.sha1_fingerprint = hex;
  }
  info.bits = 2048;
  return info;
}

// --- RSA PKCS#1 v1.5 decryption ---

namespace {

/// The RNG for blinding: mbedTLS 3.x rejects a NULL f_rng in the private
/// operation (blinding is mandatory there), so every decrypt needs one.
/// esp_fill_random() is the hardware RNG on ESP32; the host test stubs it
/// with getrandom(2).
int fill_random(void *, unsigned char *output, size_t len) {
  esp_fill_random(output, len);
  return 0;
}

/// The decryption half shared by both rsa_pkcs1_decrypt() entry points:
/// blinded PKCS#1 v1.5 decryption on an already-filled context, then the
/// padding and exact-length checks. mbedTLS reports invalid padding
/// explicitly (MBEDTLS_ERR_RSA_INVALID_PADDING) rather than the rsa crate's
/// implicit rejection that JNKPU's crypto.rs documents; the exact-length
/// check restores the JNKPU behaviour of failing the unlock on malformed
/// input either way.
int rsa_pkcs1_decrypt_with(mbedtls_rsa_context &rsa, const uint8_t *ciphertext, size_t len,
                           std::vector<uint8_t> &out) {
  if (len != KEY_BYTES)
    return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;

  // The plaintext must be exactly 64 bytes (CK+SK); any other length means
  // bad padding. The length check catches a structurally valid but
  // wrong-length block; either way the caller fails the unlock.
  std::vector<uint8_t> plain(KEY_BYTES);
  size_t plain_len = KEY_BYTES;
  int ret = mbedtls_rsa_pkcs1_decrypt(&rsa, &fill_random, nullptr, &plain_len, ciphertext, plain.data(), KEY_BYTES);

  if (ret != 0) {
    wipe(plain);
    ESP_LOGD(TAG, "rsa decrypt failed: -0x%04x", -ret);
    return ret;
  }
  if (plain_len != 64) {
    wipe(plain);
    ESP_LOGW(TAG, "Bad padding in payload (decrypted to %u bytes, expected 64)", static_cast<unsigned>(plain_len));
    return MBEDTLS_ERR_RSA_INVALID_PADDING;
  }
  // plain was sized for the full RSA block; hand back exactly the plaintext.
  plain.resize(plain_len);
  out = std::move(plain);
  return 0;
}

}  // namespace

/// Derives the context from the key bytes per call: seconds on target
/// hardware. One-shot callers and the host test use this; the server's hot
/// path goes through the RsaContext overload instead.
int rsa_pkcs1_decrypt(const NkpuKey &key, const uint8_t *ciphertext, size_t len, std::vector<uint8_t> &out) {
  if (len != KEY_BYTES)
    return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;

  mbedtls_rsa_context rsa;
  rsa_init_v15(rsa);

  mbedtls_mpi n, e, d;
  mbedtls_mpi_init(&n);
  mbedtls_mpi_init(&e);
  mbedtls_mpi_init(&d);

  int ret = mbedtls_mpi_read_binary(&n, key.n, KEY_BYTES);
  if (ret == 0)
    ret = mbedtls_mpi_lset(&e, 65537);
  if (ret == 0)
    ret = mbedtls_mpi_read_binary(&d, key.d, KEY_BYTES);
  if (ret == 0)
    ret = rsa_fill_context(rsa, n, e, d);

  mbedtls_platform_zeroize(&d, sizeof(d));
  mbedtls_mpi_free(&n);
  mbedtls_mpi_free(&e);
  mbedtls_mpi_free(&d);

  if (ret != 0) {
    mbedtls_rsa_free(&rsa);
    return ret;
  }
  ret = rsa_pkcs1_decrypt_with(rsa, ciphertext, len, out);
  mbedtls_rsa_free(&rsa);
  return ret;
}

/// Decrypts with a context derived once per key load (parse_key's out_ctx):
/// per packet this is blinding plus the two CRT exponentiations, which
/// ESP-IDF's mbedTLS port runs on the ESP32-C3's RSA accelerator
/// (CONFIG_MBEDTLS_HARDWARE_MPI). The context belongs to the server and is
/// only ever used by the unlock worker, under lock_.
int rsa_pkcs1_decrypt(RsaContext *ctx, const uint8_t *ciphertext, size_t len, std::vector<uint8_t> &out) {
  if (ctx == nullptr)
    return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
  return rsa_pkcs1_decrypt_with(ctx->rsa, ciphertext, len, out);
}

// --- AES-256-CCM encryption ---

int aes_ccm_encrypt(const uint8_t sk[32], const uint8_t *plaintext, size_t len, std::vector<uint8_t> &out) {
  if (len == 0)
    return MBEDTLS_ERR_CCM_BAD_INPUT;

  // The CCM context is a few hundred bytes; on the heap, like esp32-tang's
  // GCM.
  auto ctx = std::make_unique<mbedtls_ccm_context>();
  mbedtls_ccm_init(ctx.get());
  static constexpr uint8_t NONCE[12] = {};  // 12 bytes of zero, per MS-NKPU
  int ret = mbedtls_ccm_setkey(ctx.get(), MBEDTLS_CIPHER_ID_AES, sk, 256);
  if (ret == 0) {
    out.resize(len + 16);
    ret = mbedtls_ccm_encrypt_and_tag(ctx.get(), len, NONCE, sizeof(NONCE), nullptr, 0, plaintext, out.data(),
                                      out.data() + len, 16);
  }
  mbedtls_ccm_free(ctx.get());
  if (ret != 0) {
    ESP_LOGE(TAG, "AES-CCM encryption failed: -0x%04x", -ret);
    wipe(out);
  }
  return ret;
}

void reorder_mac(const std::vector<uint8_t> &in, std::vector<uint8_t> &out) {
  const size_t mac = 16;
  if (in.size() < mac) {
    wipe(out);
    return;
  }
  if (&in == &out) {
    // Rotate by hand: move the tail up by `mac` bytes, then copy the MAC
    // to the front.
    std::vector<uint8_t> tmp(in.end() - mac, in.end());
    memmove(out.data() + mac, in.data(), in.size() - mac);
    memcpy(out.data(), tmp.data(), mac);
    return;
  }
  out.resize(in.size());
  memcpy(out.data(), in.data() + in.size() - mac, mac);
  memcpy(out.data() + mac, in.data(), in.size() - mac);
}

}  // namespace esphome::nkpu_server