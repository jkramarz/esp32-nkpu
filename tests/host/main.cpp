// Host test for the nkpu_server protocol and crypto modules. Simulates a
// complete MS-NKPU client, the way JNKPU's NkpuProtocolTest does: option
// 43+125 reassembly, RSA decrypt, all three protocol errata, AES-CCM, and a
// round trip in which the client recovers the original CK from the reply.
//
// The key pair comes from Python's `cryptography` (see run.py, which writes
// it to a JSON file the test reads); the client half of the AES-CCM check is
// done here with mbedTLS, the same library the ESP32 uses.

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// mbedTLS 4 moved the legacy headers under mbedtls/private/ and gates their
// declarations (see nkpu_crypto.cpp); the RSA side goes through the
// component's API, so this file only needs the CCM client check and the
// zeroize helper.
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include <mbedtls/private/ccm.h>
#include <mbedtls/platform_util.h>

#include "nkpu_crypto.h"
#include "nkpu_protocol.h"

namespace {

int failures = 0;

void check(bool ok, const char *what) {
  if (ok) {
    std::printf("ok   %s\n", what);
  } else {
    std::printf("FAIL %s\n", what);
    failures++;
  }
}

/// Reads a flat JSON object of base64url / integer members: the test key
/// file run.py writes.
bool read_test_key(const char *path, std::vector<uint8_t> &n, std::vector<uint8_t> &d) {
  std::FILE *f = std::fopen(path, "rb");
  if (!f)
    return false;
  std::string json;
  char buf[4096];
  size_t got;
  while ((got = std::fread(buf, 1, sizeof(buf), f)) > 0)
    json.append(buf, got);
  std::fclose(f);

  // The file is {"n": "...", "d": "...", "e": 65537}. Pull the two strings
  // out by hand: the test main does not link the JsonDocument stub, which is
  // all the component's own parser needs. The writer puts a space after the
  // colon; the members are base64url, which never contains a quote, so a
  // simple scan between quotes works.
  auto member = [&json](const char *name) -> std::string {
    std::string key = std::string("\"") + name + "\":";
    size_t start = json.find(key);
    if (start == std::string::npos)
      return {};
    start = json.find('"', start + key.size());
    if (start == std::string::npos)
      return {};
    start++;
    size_t end = json.find('"', start);
    if (end == std::string::npos)
      return {};
    return json.substr(start, end - start);
  };

  // base64url decode. The writer's output for a 256-byte member is 344
  // chars: 342 data chars plus "==", already a multiple of 4, so the
  // padding loop below adds nothing and the decode stops at the first '='.
  auto b64 = [](const std::string &s) -> std::vector<uint8_t> {
    std::string b64 = s;
    for (char &c : b64) {
      if (c == '-')
        c = '+';
      else if (c == '_')
        c = '/';
    }
    while (b64.size() % 4)
      b64 += '=';
    std::vector<uint8_t> out(b64.size());
    // base64 decode by hand: the host stub does not have mbedtls's.
    static int8_t inv[256];
    static bool init = false;
    if (!init) {
      std::memset(inv, -1, sizeof(inv));
      for (int i = 0; i < 26; i++)
        inv[static_cast<uint8_t>('A' + i)] = static_cast<int8_t>(i);
      for (int i = 0; i < 26; i++)
        inv[static_cast<uint8_t>('a' + i)] = static_cast<int8_t>(26 + i);
      for (int i = 0; i < 10; i++)
        inv[static_cast<uint8_t>('0' + i)] = static_cast<int8_t>(52 + i);
      inv[static_cast<uint8_t>('+')] = 62;
      inv[static_cast<uint8_t>('/')] = 63;
      init = true;
    }
    int val = 0, bits = 0;
    size_t out_len = 0;
    for (char c : b64) {
      if (c == '=')
        break;
      int8_t d = inv[static_cast<uint8_t>(c)];
      if (d < 0) {
        std::fprintf(stderr, "b64: bad char '%c' (0x%02x)\n", c, static_cast<unsigned char>(c));
        return {};
      }
      val = (val << 6) | d;
      bits += 6;
      if (bits >= 8) {
        out[out_len++] = static_cast<uint8_t>((val >> (bits - 8)) & 0xff);
        bits -= 8;
        val &= (1u << bits) - 1;
      }
    }
    // The bits left after the loop are padding zeros, not data: for the
    // writer's 344-char output the final group is 2 chars + "==", whose 12
    // bits emit the last byte inside the loop and leave 4. Drop them.
    out.resize(out_len);
    return out;
  };

  std::string ns = member("n");
  std::string ds = member("d");
  if (ns.empty() || ds.empty()) {
    std::fprintf(stderr, "read_test_key: members missing or empty (json %zu bytes)\n", json.size());
    return false;
  }
  n = b64(ns);
  d = b64(ds);
  if (n.empty() || d.empty()) {
    std::fprintf(stderr, "read_test_key: base64 decode failed (n=%zu, d=%zu chars)\n", ns.size(), ds.size());
    return false;
  }
  if (n.size() != 256 || d.size() != 256) {
    std::fprintf(stderr, "read_test_key: decoded to the wrong size (n=%zu, d=%zu)\n", n.size(), d.size());
    return false;
  }
  return true;
}

}  // namespace

int main(int argc, char **argv) {
  if (argc < 3) {
    std::fprintf(stderr, "usage: %s <key.json> <adm.b64>\n", argv[0]);
    return 2;
  }

  // --- The key ---
  std::vector<uint8_t> n, d;
  if (!read_test_key(argv[1], n, d)) {
    std::fprintf(stderr, "cannot read the test key from %s\n", argv[1]);
    return 2;
  }

  esphome::nkpu_server::NkpuKey key{};
  if (n.size() != 256 || d.size() != 256) {
    std::fprintf(stderr, "the test key is not 256+256 bytes\n");
    return 2;
  }
  memcpy(key.n, n.data(), 256);
  memcpy(key.d, d.data(), 256);

  // serialize_key is the write half of the NVS store: it must produce
  // exactly what parse_key() accepts back. (It once cast the null document
  // with as<JsonObject>() instead of converting with to<>(), stored the
  // four bytes "null", and the device ignored its own key at boot.)
  {
    std::string ser = esphome::nkpu_server::serialize_key(key);
    esphome::nkpu_server::NkpuKey back{};
    std::string error;
    bool ok = esphome::nkpu_server::parse_key(ser.c_str(), ser.size(), back, error);
    check(ok && std::equal(back.n, back.n + 256, key.n) && std::equal(back.d, back.d + 256, key.d),
          "serialize_key round-trips through parse_key");
  }

  // --- The client's keys ---
  // The same values the generators in run.py / run_wsl.sh encrypt:
  // ck = 0x11..0x30, sk = 0xa0..0xbf, each 32 bytes.
  const uint8_t ck[32] = {0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                          0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
                          0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
                          0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30};
  const uint8_t sk[32] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
                          0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
                          0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf};

  // --- The client: RSA PKCS#1 v1.5 encrypt with Python's public key ---
  // run.py produced the ciphertext; the ADM arrives as a second file.
  const char *adm_path = argv[2];
  std::string adm_b64;
  {
    std::FILE *f = std::fopen(adm_path, "rb");
    if (!f) {
      std::fprintf(stderr, "cannot read the ciphertext from %s\n", adm_path);
      return 2;
    }
    char buf[4096];
    size_t got;
    while ((got = std::fread(buf, 1, sizeof(buf), f)) > 0)
      adm_b64.append(buf, got);
    std::fclose(f);
  }
  // base64url -> bytes. Same decoder as the key's: 256 bytes of ciphertext
  // is 344 base64url chars, the final group encoding 1 byte.
  std::string b64 = adm_b64;
  for (char &c : b64) {
    if (c == '-')
      c = '+';
    else if (c == '_')
      c = '/';
  }
  while (b64.size() % 4)
    b64 += '=';
  std::vector<uint8_t> adm;
  {
    static int8_t inv[256];
    static bool init = false;
    if (!init) {
      std::memset(inv, -1, sizeof(inv));
      for (int i = 0; i < 26; i++)
        inv[static_cast<uint8_t>('A' + i)] = static_cast<int8_t>(i);
      for (int i = 0; i < 26; i++)
        inv[static_cast<uint8_t>('a' + i)] = static_cast<int8_t>(26 + i);
      for (int i = 0; i < 10; i++)
        inv[static_cast<uint8_t>('0' + i)] = static_cast<int8_t>(52 + i);
      inv[static_cast<uint8_t>('+')] = 62;
      inv[static_cast<uint8_t>('/')] = 63;
      init = true;
    }
    int val = 0, bits = 0;
    for (char c : b64) {
      if (c == '=')
        break;
      int8_t dv = inv[static_cast<uint8_t>(c)];
      if (dv < 0) {
        std::fprintf(stderr, "the ciphertext is not base64\n");
        return 2;
      }
      val = (val << 6) | dv;
      bits += 6;
      if (bits >= 8) {
        adm.push_back(static_cast<uint8_t>((val >> (bits - 8)) & 0xff));
        bits -= 8;
        val &= (1u << bits) - 1;
      }
    }
    // The leftover bits are padding zeros, not data (see the key decoder).
  }
  if (adm.size() != 256) {
    std::fprintf(stderr, "the ciphertext is %zu bytes, expected 256\n", adm.size());
    return 2;
  }

  // --- Build the DHCPv4 request, the way the JNKPU test does ---
  // 236 (BOOTP) + 4 (magic) + 2+9 (opt 60) + 2+2+20+2+128 (opt 43: the
  // option header, then both sub-options) + 2+4+3+128 (opt 125) + 1 (END).
  std::vector<uint8_t> pkt(236 + 4 + 2 + 9 + 2 + 2 + 20 + 2 + 128 + 2 + 4 + 3 + 128 + 1, 0);
  size_t i = 236;
  pkt[0] = 1;  // bootrequest
  pkt[1] = 1;  // ethernet
  pkt[2] = 6;
  pkt[4] = 0xde;  // transaction id
  pkt[5] = 0xad;
  pkt[6] = 0xbe;
  pkt[7] = 0xef;
  pkt[28] = 0x02;  // client MAC
  pkt[29] = 0xb3;
  pkt[30] = 0x21;
  pkt[31] = 0x4c;
  pkt[32] = 0x9a;
  pkt[33] = 0x11;
  pkt[i++] = 0x63;  // magic cookie
  pkt[i++] = 0x82;
  pkt[i++] = 0x53;
  pkt[i++] = 0x63;
  pkt[i++] = 60;  // option 60: vendor class "BITLOCKER"
  pkt[i++] = 9;
  memcpy(&pkt[i], "BITLOCKER", 9);
  i += 9;
  pkt[i++] = 0x2b;  // option 43: suboption 1 (thumbprint) + suboption 2 (first half)
  pkt[i++] = static_cast<uint8_t>(2 + 20 + 2 + 128);
  pkt[i++] = 0x01;
  pkt[i++] = 0x14;
  for (int t = 0; t < 20; t++)  // the thumbprint, ignored by the server
    pkt[i++] = static_cast<uint8_t>(t);
  pkt[i++] = 0x02;
  pkt[i++] = 128;
  memcpy(&pkt[i], adm.data(), 128);
  i += 128;
  pkt[i++] = 0x7d;  // option 125: Microsoft + second half
  pkt[i++] = static_cast<uint8_t>(4 + 3 + 128);
  pkt[i++] = 0x00;
  pkt[i++] = 0x00;
  pkt[i++] = 0x01;
  pkt[i++] = 0x37;
  pkt[i++] = 130;  // data length (redundant), suboption code, suboption length
  pkt[i++] = 0x01;
  pkt[i++] = 128;
  memcpy(&pkt[i], adm.data() + 128, 128);
  i += 128;
  pkt[i++] = 0xff;  // END

  // --- The server: the modules under test ---
  esphome::nkpu_server::Dhcpv4Payload p = esphome::nkpu_server::dhcpv4_get_payload(pkt.data(), pkt.size());
  check(p.complete && p.marker, "options 43 + 125 reassemble into the 256-byte ADM");
  check(p.marker && std::equal(p.adm.begin(), p.adm.end(), adm.begin()), "the ADM matches the ciphertext");

  std::vector<uint8_t> plain;
  int ret = esphome::nkpu_server::rsa_pkcs1_decrypt(key, p.adm.data(), p.adm.size(), plain);
  check(ret == 0, "RSA decrypt succeeds");
  check(plain.size() == 64 && std::equal(plain.begin(), plain.begin() + 32, std::begin(ck)),
        "RSA decrypt recovers the client key");
  check(plain.size() == 64 && std::equal(plain.begin() + 32, plain.end(), std::begin(sk)),
        "RSA decrypt recovers the session key");

  // --- The derived-context cache: parse_key derives once, decrypt reuses ---
  // This is the server's hot path: the context is built at provision,
  // activation or boot load, and every unlock packet decrypts with it.
  {
    esphome::nkpu_server::RsaContext *ctx = nullptr;
    esphome::nkpu_server::NkpuKey derived_key{};
    std::string error;
    std::string ser = esphome::nkpu_server::serialize_key(key);
    bool ok = esphome::nkpu_server::parse_key(ser.c_str(), ser.size(), derived_key, error, &ctx);
    check(ok && ctx != nullptr && error.empty(), "parse_key hands back the derived context");
    check(ok && std::equal(derived_key.n, derived_key.n + 256, key.n) &&
              std::equal(derived_key.d, derived_key.d + 256, key.d),
          "the derived key matches the original");

    std::vector<uint8_t> plain_cached;
    ret = esphome::nkpu_server::rsa_pkcs1_decrypt(ctx, adm.data(), adm.size(), plain_cached);
    check(ret == 0 && plain_cached == plain, "the cached context decrypts identically to the per-call path");

    std::vector<uint8_t> plain_cached2;
    ret = esphome::nkpu_server::rsa_pkcs1_decrypt(ctx, adm.data(), adm.size(), plain_cached2);
    check(ret == 0 && plain_cached2 == plain, "a second decrypt with the same context works (fresh blinding)");

    // A failed parse frees the context it was handed and leaves null behind.
    esphome::nkpu_server::RsaContext *second = nullptr;
    ok = esphome::nkpu_server::parse_key(ser.c_str(), ser.size(), derived_key, error, &second);
    check(ok && second != nullptr, "parse_key can derive a second context");
    const char bad_json[] = "{\"n\": \"x\", \"e\": 65537, \"d\": \"y\"}";
    bool bad = esphome::nkpu_server::parse_key(bad_json, sizeof(bad_json) - 1, derived_key, error, &second);
    check(!bad && second == nullptr, "a failed parse frees the context and leaves null");

    esphome::nkpu_server::rsa_free_context(nullptr);  // must not crash
    esphome::nkpu_server::rsa_free_context(ctx);
  }

  // Erratum 1: the 12-byte header in front of CK.
  static constexpr uint8_t CK_HEADER[12] = {0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x20, 0x00, 0x00};
  std::vector<uint8_t> headered_ck;
  if (plain.size() >= 32) {
    headered_ck.reserve(44);
    headered_ck.insert(headered_ck.end(), CK_HEADER, CK_HEADER + 12);
    headered_ck.insert(headered_ck.end(), plain.begin(), plain.begin() + 32);
  }
  check(headered_ck.size() == 44, "the headered CK is 44 bytes");
  check(headered_ck.size() == 44 && std::equal(CK_HEADER, CK_HEADER + 12, headered_ck.begin()),
        "ERRATUM 1: the 12-byte header");

  // Errata 2 and 3: AES-CCM, 60 bytes, MAC first.
  std::vector<uint8_t> ccm_out;
  ret = esphome::nkpu_server::aes_ccm_encrypt(sk, headered_ck.data(), headered_ck.size(), ccm_out);
  check(ret == 0, "AES-CCM encryption succeeds");
  check(ccm_out.size() == 60, "ERRATUM 2: the CCM output is 60 bytes, not the spec's 32/48");
  std::vector<uint8_t> reordered;
  esphome::nkpu_server::reorder_mac(ccm_out, reordered);
  check(ccm_out.size() == 60 && reordered.size() == 60 &&
            std::equal(ccm_out.begin() + 44, ccm_out.end(), reordered.begin()),
        "ERRATUM 3: the MAC is at the front");
  check(ccm_out.size() == 60 && reordered.size() == 60 &&
            std::equal(ccm_out.begin(), ccm_out.begin() + 44, reordered.begin() + 16),
        "ERRATUM 3: the ciphertext follows the MAC");

  // The reply packet.
  std::vector<uint8_t> reply =
      esphome::nkpu_server::dhcpv4_construct_payload(reordered.data(), reordered.size(), pkt.data(), pkt.size());
  check(reply.size() == 256 + 60, "the reply packet is 316 bytes");
  check(reply.size() == 316 && reply[0] == 2, "boot reply");
  check(reply.size() == 316 && std::equal(pkt.begin() + 4, pkt.begin() + 8, reply.begin() + 4),
        "the transaction id is cloned");
  check(reply.size() == 316 && std::equal(pkt.begin() + 28, pkt.begin() + 34, reply.begin() + 28),
        "the client MAC is cloned");
  check(reply.size() == 316 && reply[251] == 0x2b && reply[252] == 62 && reply[253] == 2 && reply[254] == 60,
        "option 43 wraps the 60-byte payload with the 2-byte sub-header");
  check(reply.size() == 316 && reply[315] == 0xff, "END option");

  // --- Malformed and truncated packets: ignored, not parsed ---
  // The same cases the JNKPU Rust port tests (rejects_truncated_packets,
  // bad magic cookie, missing END, no BITLOCKER marker). Every one must
  // yield complete == false; none of them may read past the end.
  {
    auto truncated = esphome::nkpu_server::dhcpv4_get_payload(pkt.data(), pkt.size() - 1);
    check(!truncated.complete, "a packet truncated before the END is ignored");
  }
  {
    std::vector<uint8_t> bad_cookie = pkt;
    bad_cookie[236] = 0x00;  // clobber the magic cookie
    auto p2 = esphome::nkpu_server::dhcpv4_get_payload(bad_cookie.data(), bad_cookie.size());
    check(!p2.complete, "a bad magic cookie is ignored");
  }
  {
    std::vector<uint8_t> no_end = pkt;
    no_end.pop_back();  // drop the END option
    auto p3 = esphome::nkpu_server::dhcpv4_get_payload(no_end.data(), no_end.size());
    check(!p3.complete, "a packet without the END option is ignored");
  }
  {
    std::vector<uint8_t> no_marker = pkt;
    memset(&no_marker[236 + 4 + 2 + 2], 'X', 9);  // clobber "BITLOCKER"
    auto p4 = esphome::nkpu_server::dhcpv4_get_payload(no_marker.data(), no_marker.size());
    check(!p4.complete, "a packet without the BITLOCKER marker is ignored");
  }
  {
    auto tiny = esphome::nkpu_server::dhcpv4_get_payload(pkt.data(), 100);
    check(!tiny.complete, "a packet shorter than the BOOTP header is ignored");
  }
  // A wrong-length ciphertext is refused before any RSA work.
  {
    std::vector<uint8_t> plain_out;
    int r = esphome::nkpu_server::rsa_pkcs1_decrypt(key, adm.data(), 100, plain_out);
    check(r != 0 && plain_out.empty(), "a wrong-length ciphertext is refused");
  }
  // A random 256-byte block is not a valid PKCS#1 v1.5 padding: it must
  // fail, not decrypt to something.
  {
    std::vector<uint8_t> garbage(256, 0xab);
    std::vector<uint8_t> plain_out;
    int r = esphome::nkpu_server::rsa_pkcs1_decrypt(key, garbage.data(), garbage.size(), plain_out);
    check(r != 0, "a garbage ciphertext fails the padding check");
  }

  // --- The client verifies the reply: the step that actually matters ---
  // Undo the MAC reordering (RFC 3610 ordering), then AES-CCM decrypt under
  // SK with a 12-byte nonce and a 128-bit tag. If this returns the CK, the
  // wire format is right — which is the only claim worth making.
  std::vector<uint8_t> bcorder(60);
  if (reordered.size() == 60) {
    memcpy(bcorder.data(), reordered.data() + 16, 44);  // body
    memcpy(bcorder.data() + 44, reordered.data(), 16);  // MAC back to where RFC 3610 expects it
  }

  mbedtls_ccm_context ctx;
  mbedtls_ccm_init(&ctx);
  std::vector<uint8_t> recovered(44);
  static constexpr uint8_t ZERO[12] = {};
  ret = mbedtls_ccm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, sk, 256);
  if (ret == 0)
    ret = mbedtls_ccm_auth_decrypt(&ctx, 44, ZERO, sizeof(ZERO), nullptr, 0, bcorder.data(), recovered.data(),
                                   bcorder.data() + 44, 16);
  mbedtls_ccm_free(&ctx);
  check(ret == 0, "the client's AES-CCM decrypt succeeds");
  check(std::equal(CK_HEADER, CK_HEADER + 12, recovered.begin()), "the client recovers the headered CK");
  check(std::equal(recovered.begin() + 12, recovered.end(), std::begin(ck)),
        "round trip: the client recovers the original CK from the reply");

  if (failures != 0) {
    std::printf("\n%d check(s) FAILED\n", failures);
    return 1;
  }
  std::printf("\nAll checks passed.\n");
  return 0;
}