#include "nkpu_protocol.h"

#include <cstring>

#include <mbedtls/platform_util.h>

namespace esphome::nkpu_server {

namespace {

uint16_t be16(const uint8_t *p) { return (uint16_t(p[0]) << 8) | p[1]; }

void put16(uint8_t *p, uint16_t v) {
  p[0] = v >> 8;
  p[1] = v & 0xff;
}

}  // namespace

// --- DHCPv4 ---

Dhcpv4Payload dhcpv4_get_payload(const uint8_t *b, size_t len) {
  Dhcpv4Payload out;
  // The vendor section starts after the BOOTP header; the next 4 bytes must
  // be the "magic number" 0x63 0x82 0x53 0x63 (RFC 1497).
  size_t i = BOOTP_HEADER_LEN;
  if (len < i + 4 || memcmp(b + i, "\x63\x82\x53\x63", 4) != 0)
    return out;  // probably not interesting: we see all DHCP traffic
  i += 4;

  size_t index1 = SIZE_MAX;  // location of the first half of the ADM
  size_t index2 = SIZE_MAX;  // location of the second half

  // Options come in blocks: a 1-byte code, then (except 0 and 255) a
  // 1-byte length. 255 marks the end.
  while (i < len && b[i] != 255) {
    uint8_t code = b[i++];
    if (code != 0 && code != 255) {
      if (i >= len)
        return out;  // truncated
      size_t length = b[i++];
      if (i + length > len)
        return out;  // truncated payload

      // Vendor code 60 should contain BITLOCKER.
      if (code == 60 && length == 9 && memcmp(b + i, "BITLOCKER", 9) == 0)
        out.marker = true;
      // Option 125 (0x7d): Microsoft's vendor specific extension; the 2nd
      // half of the ADM is after the enterprise number, a data length, a
      // suboption code and its length.
      if (code == 0x7d && i + 4 <= len && memcmp(b + i, "\x00\x00\x01\x37", 4) == 0)
        index2 = i + 7;
      // Option 43 (0x2b): 1 byte 0x01, length 0x14, 20-byte SHA-1 cert
      // thumbprint, then 0x02, length 128 and the first half of the ADM.
      // The thumbprint is ignored (one key pair, like JNKPU).
      if (code == 0x2b)
        index1 = i + 24;

      i += length;
    }
  }

  // The END marker, the BITLOCKER tag, and both halves within the packet.
  if (i >= len || b[i] != 255)
    return out;
  if (!out.marker)
    return out;
  if (index1 == SIZE_MAX || index2 == SIZE_MAX)
    return out;
  if (index1 + 128 > len || index2 + 128 > len)
    return out;

  memcpy(out.adm.data() + 0, b + index1, 128);
  memcpy(out.adm.data() + 128, b + index2, 128);
  out.complete = true;
  return out;
}

std::vector<uint8_t> dhcpv4_construct_payload(const uint8_t *encrypted, size_t encrypted_len,
                                              const uint8_t *b, size_t len) {
  if (encrypted_len != 60 || len < 34)
    return {};

  // 256 bytes of header + the 60-byte payload: the size the protocol uses.
  std::vector<uint8_t> r(256 + 60, 0);
  r[0] = 2;   // message type: boot reply
  r[1] = 1;   // type ethernet
  r[2] = 6;   // hardware address length
  r[3] = 0;   // hops
  memcpy(r.data() + 4, b + 4, 4);            // transaction id cloned
  r[10] = 0x80;                              // bootpflags: broadcast flag
  memcpy(r.data() + 28, b + 28, 6);          // clone client mac
  memcpy(r.data() + 236, "\x63\x82\x53\x63", 4);  // magic cookie
  r[240] = 0x3c;                             // option 60: vendor class
  r[241] = 0x9;
  memcpy(r.data() + 242, "BITLOCKER", 9);
  r[251] = 0x2b;  // option 43: vendor specific information...
  r[252] = 62;    // ...length
  r[253] = 2;     // reply code
  r[254] = 60;    // payload length
  memcpy(r.data() + 255, encrypted, 60);
  r[315] = 0xff;  // END
  return r;
}

// --- DHCPv6 ---

std::vector<uint8_t> dhcpv6_get_payload(const uint8_t *b, size_t len) {
  // First byte is the message type; for NKPU it must be 11,
  // Information-request. Everything else is not interesting.
  if (len == 0 || b[0] != 11)
    return {};
  size_t i = 4;  // skip type and transaction id

  bool marker = false;
  size_t index = SIZE_MAX;

  // Options: 16-bit code, 16-bit length, then data.
  while (i < len) {
    if (i + 4 > len)
      return {};
    uint16_t option = be16(b + i);
    i += 2;
    size_t length = be16(b + i);
    i += 2;

    // Option 16 (OPTION_VENDOR_CLASS), the BITLOCKER marker: a static
    // 15-byte structure.
    if (option == 16 && length == 15) {
      if (i + 15 > len)
        return {};
      if (memcmp(b + i, "\x00\x00\x01\x37", 4) == 0) {
        size_t i2 = i + 4 + 2;  // skip enterprise number and data length
        if (memcmp(b + i2, "BITLOCKER", 9) == 0)
          marker = true;
      }
    }
    // Option 17 (OPTION_VENDOR_OPTS): 288 bytes = enterprise number (4),
    // suboption 1 header + 20-byte hash (24), suboption 2 header (4), then
    // the 256-byte ADM.
    if (option == 17 && length == 288) {
      if (i + 288 > len)
        return {};
      index = i + 4 + 4 + 20 + 4;
    }

    if (i + length > len)
      return {};
    i += length;
  }

  if (!marker || index == SIZE_MAX)
    return {};
  return std::vector<uint8_t>(b + index, b + index + 256);
}

std::vector<uint8_t> dhcpv6_construct_payload(const uint8_t *encrypted, size_t encrypted_len,
                                              const uint8_t *b, size_t len) {
  if (encrypted_len != 60 || len < 4)
    return {};

  // Message type + transaction id (4), server DUID (18), BITLOCKER vendor
  // class (19), vendor options (12 + 60).
  std::vector<uint8_t> r(4 + 18 + 19 + 12 + 60, 0);
  memcpy(r.data(), b, 4);
  r[0] = 7;  // Reply

  size_t i = 4;
  // Server DUID block: "link-layer-address-plus-time" type with a fixed,
  // made-up value. Windows 10 1809 ignores the reply without one.
  put16(r.data() + i, 2);    // option code: server identifier
  put16(r.data() + i + 2, 14);
  put16(r.data() + i + 4, 1);  // DUID type
  put16(r.data() + i + 6, 1);  // hwtype ethernet
  for (uint8_t x = 0; x < 10; x++)
    r[i + 8 + x] = x + 1;
  i += 18;

  // BITLOCKER vendor class block.
  put16(r.data() + i, 0x10);
  put16(r.data() + i + 2, 0x0f);
  memcpy(r.data() + i + 4, "\x00\x00\x01\x37", 4);
  put16(r.data() + i + 8, 9);
  memcpy(r.data() + i + 10, "BITLOCKER", 9);
  i += 19;

  // Vendor options block with the payload.
  put16(r.data() + i, 0x11);
  put16(r.data() + i + 2, 68);
  memcpy(r.data() + i + 4, "\x00\x00\x01\x37", 4);
  put16(r.data() + i + 8, 2);   // suboption code
  put16(r.data() + i + 10, 60);  // suboption length
  memcpy(r.data() + i + 12, encrypted, 60);

  return r;
}

}  // namespace esphome::nkpu_server