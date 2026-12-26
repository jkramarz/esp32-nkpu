#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <ArduinoJson.h>

// The MS-NKPU protocol crypto: parsing an RSA-2048 key from JSON, RSA PKCS#1
// v1.5 decryption of the client payload, and AES-256-CCM encryption of the
// reply. Knows nothing about DHCP, HTTP or ESPHome entities; callers pass
// bytes and get bytes back. A port of JNKPU's crypto.rs (rsa + ccm crates)
// onto mbedTLS.
//
// Requires mbedTLS 4 (ESP-IDF 6; ESPHome 2026.12+): the legacy RSA/CCM
// declarations live under mbedtls/private/ behind MBEDTLS_ALLOW_PRIVATE_ACCESS
// and MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS (the .cpp defines both before any
// mbedtls include), and mbedTLS 4 dropped mbedtls_rsa_import/complete and
// deduce_primes -- rsa_fill_context derives the CRT parameters from (n, e, d)
// itself.
//
// Not thread-safe by itself: the key is read-only once provisioned, and the
// owner's mutex guards everything around these calls.

namespace esphome::nkpu_server {

/// Overwrite the whole buffer, including spare capacity, and empty it.
void wipe(std::string &s);
void wipe(std::vector<uint8_t> &v);

/// Wipes a string or vector when it goes out of scope, for data that carries
/// private keys or passwords.
template<typename T> struct ScopedWipe {
  T &buf;
  ~ScopedWipe() { wipe(this->buf); }
};

/// ArduinoJson allocator that zeroes every block before it is freed, for
/// documents that may hold the private exponent.
class WipingAllocator : public ArduinoJson::Allocator {
 public:
  void *allocate(size_t size) override;
  void deallocate(void *ptr) override;
  void *reallocate(void *ptr, size_t new_size) override;

  static WipingAllocator *instance();
};

/// The RSA private key MS-NKPU needs: 2048 bits, public exponent 65537.
struct NkpuKey {
  uint8_t n[256];  // modulus
  uint8_t d[256];  // private exponent
  ~NkpuKey();
};

/// An RSA context derived from a provisioned key: the prime factorisation
/// and CRT parameters (P, Q, DP, DQ, QP) that deduce_primes() computes from
/// (n, e, d), validated and ready for private-key operations. Deriving them
/// is the seconds-long part of an unlock on target hardware; the server
/// derives the context once per key load -- provision, activation, boot --
/// and the unlock worker reuses it for every packet. Opaque: parse_key()
/// creates it (out_ctx), rsa_free_context() destroys it.
struct RsaContext;

/// Frees a derived context; null is fine.
void rsa_free_context(RsaContext *ctx);

/// Public facts about the key, for /status: never the private part.
struct KeyInfo {
  std::string sha1_fingerprint;  // hex of SHA-1(n), like a cert thumbprint
  size_t bits;
};

/// Parses one RSA JWK (`{"n": "...", "e": 65537, "d": "..."}`, base64url,
/// optionally with standard base64 or PEM input ignored). The key must be
/// 2048 bits. On any error `key` is untouched and `error` holds a short
/// message that is safe to log and send. When `out_ctx` is not null the slot
/// is replaced unconditionally: any context it points to is freed, on
/// success it receives the derived, validated context (the caller owns it),
/// and on failure it is left null.
bool parse_key(const char *json, size_t len, NkpuKey &key, std::string &error, RsaContext **out_ctx = nullptr);

/// The key as a compact JSON payload parse_key() accepts, private part
/// included. The caller wipes the result.
std::string serialize_key(const NkpuKey &key);

/// Base64url (no padding) of a buffer.
std::string base64url(const uint8_t *data, size_t len);

/// Public facts for /status and the log. SHA-1 of the DER modulus is only a
/// hint here: MS-NKPU clients send the certificate thumbprint and this
/// server ignores it (like JNKPU), so nothing is looked up by it.
KeyInfo key_info(const NkpuKey &key);

/// Decrypts the client's 256-byte PKCS#1 v1.5 payload into CK+SK (64 bytes).
/// Two entry points: the NkpuKey one derives the CRT parameters per call
/// (seconds on target hardware -- one-shot callers, the host test), the
/// RsaContext one reuses parameters derived once per key load, leaving only
/// blinding and the two CRT exponentiations, which ESP-IDF's mbedTLS port
/// runs on the ESP32-C3's RSA accelerator (CONFIG_MBEDTLS_HARDWARE_MPI).
/// mbedTLS reports invalid padding explicitly (MBEDTLS_ERR_RSA_INVALID_PADDING),
/// unlike the rsa crate's implicit rejection that JNKPU's crypto.rs documents;
/// the exact length check restores the Java/JNKPU behaviour of failing the
/// unlock ("Bad padding in payload") either way.
/// @return 0 on success.
int rsa_pkcs1_decrypt(const NkpuKey &key, const uint8_t *ciphertext, size_t len, std::vector<uint8_t> &out);
int rsa_pkcs1_decrypt(RsaContext *ctx, const uint8_t *ciphertext, size_t len, std::vector<uint8_t> &out);

/// Encrypts the 44-byte (12-byte header + CK) reply under SK with
/// AES-256-CCM: 12-byte zero nonce, 16-byte MAC, no additional data. The
/// output is 60 bytes in RFC 3610 ordering (ciphertext then MAC); use
/// reorder_mac() for what Microsoft expects.
/// @return 0 on success.
int aes_ccm_encrypt(const uint8_t sk[32], const uint8_t *plaintext, size_t len, std::vector<uint8_t> &out);

/// Moves the 16-byte MAC from the end (RFC 3610) to the start, which is what
/// BitLocker's implementation expects. `in` and `out` may be the same buffer.
void reorder_mac(const std::vector<uint8_t> &in, std::vector<uint8_t> &out);

}  // namespace esphome::nkpu_server