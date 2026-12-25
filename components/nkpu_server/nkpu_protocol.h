#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace esphome::nkpu_server {

// The DHCP packet layouts of MS-NKPU: a port of JNKPU's dhcpv4.rs /
// dhcpv6.rs (get_payload / construct_payload) onto raw bytes and lwIP. No
// crypto, no sockets; the listener in nkpu_server.cpp drives these.

/// The size of the BOOTP header up to and including the boot file name
/// (RFC 951): op(1) htype(1) hlen(1) hops(1) xid(4) secs(2) flags(2)
/// ciaddr(4) yiaddr(4) siaddr(4) giaddr(4) chaddr(16) sname(64) file(128).
static constexpr size_t BOOTP_HEADER_LEN = 236;

/// Which half of the reassembled payload a DHCPv4 option carried.
struct Dhcpv4Payload {
  bool marker{false};   // the packet said "BITLOCKER"
  std::array<uint8_t, 256> adm{};  // encrypted CK+SK, reassembled
  bool complete{false};
};

/// DHCPv4 (BOOTP, RFC 951): extracts the 256-byte ADM from a request that
/// carries option 60 "BITLOCKER", option 43 (0x2b) with the first half and
/// option 125 (0x7d, Microsoft) with the second half. Bounds-checked like
/// JNKPU: malformed or truncated packets yield complete == false.
Dhcpv4Payload dhcpv4_get_payload(const uint8_t *packet, size_t len);

/// Builds the BOOTP reply carrying the 60-byte encrypted payload. The
/// transaction id (bytes 4..8) and the client MAC (bytes 28..34) are cloned
/// from the original packet. `original` must be at least 34 bytes.
/// @return the reply, or empty if `encrypted` is not 60 bytes or the
/// original is too short.
std::vector<uint8_t> dhcpv4_construct_payload(const uint8_t *encrypted, size_t encrypted_len,
                                              const uint8_t *original, size_t original_len);

/// DHCPv6: extracts the 256-byte ADM from an Information-request (message
/// type 11) carrying option 16 "BITLOCKER" and option 17 (288 bytes).
/// Bounds-checked like JNKPU.
std::vector<uint8_t> dhcpv6_get_payload(const uint8_t *packet, size_t len);

/// Builds the DHCPv6 reply (message type 7) with the server DUID block, the
/// BITLOCKER vendor class and the vendor options block holding `encrypted`
/// (60 bytes). The message type and transaction id are cloned from the
/// original. Like JNKPU, the server DUID is fixed nonsense: Windows 10 1809
/// only cares that a server ID block exists.
/// @return the reply, or empty if `encrypted` is not 60 bytes or the
/// original is shorter than 4 bytes.
std::vector<uint8_t> dhcpv6_construct_payload(const uint8_t *encrypted, size_t encrypted_len,
                                              const uint8_t *original, size_t original_len);

}  // namespace esphome::nkpu_server