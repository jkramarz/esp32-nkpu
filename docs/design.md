# ESPHome external component: nkpu_server

Status: implemented; not yet run on hardware. This document covers only what
differs from [esp32-tang's design doc](https://github.com/Stunkymonkey/esp32-tang/blob/main/docs/esphome-component.md) — that
one covers everything shared (key storage, activation, auth backoff, the HTTP
handler's behaviour against `web_server_base`, stack sizes, wiping secrets from
RAM). What follows is the NKPU protocol itself and the deltas.

## The protocol

MS-NKPU ([spec](https://msdn.microsoft.com/en-us/library/hh537327.aspx)), ported from
[JNKPU](https://github.com/iprice/JNKPU/blob/master/README.md). A BitLocker client (TPM + wired network + PXE) boots and
sends a DHCP request whose vendor class is `BITLOCKER`, carrying CK+SK (64 bytes)
encrypted with the server's RSA-2048 public key (PKCS#1 v1.5, exactly 256 bytes):

- **IPv4:** option 60 `BITLOCKER` marker; option 43 (0x2b) suboption 2 carries the
  first half of the ciphertext after a 24-byte suboption-1 header (thumbprint,
  ignored); option 125 (0x7d, Microsoft enterprise number 0x00000137) carries the
  second half. The JNKPU fork's `NkpuProtocolTest` and its client recipe are the
  reference for the exact bytes.
- **IPv6:** Information-request (message type 11); option 16 `BITLOCKER` marker
  (15-byte static structure), option 17 (288 bytes) carries the whole package
  after a 32-byte suboption header.

The server decrypts, prepends the 12-byte header
`2c 00 00 00 01 00 00 00 06 20 00 00` to CK, encrypts the 44 bytes with
AES-256-CCM under SK (12-byte zero nonce, 16-byte tag), moves the tag to the
front, and wraps the 60 bytes in the reply packet (BOOTP reply for IPv4, DHCPv6
reply with a fixed server DUID block for IPv6 — Windows 10 1809 ignores a reply
without one). The three "errata" (header, 60-byte payload, MAC first) are the
spec's undocumented deviations; JNKPU has them right and so does this port.

Every parse is bounds-checked (the Java original could die on a truncated
packet); a malformed packet is simply ignored, exactly as JNKPU's "not
interesting" path.

## Differences from esp32-tang

- **No HTTP protocol for the service itself.** The endpoints are UDP 67 and
  547; only the management half (`/provision`, `/activate`, `/deactivate`,
  `/wipe`, `/status`) is HTTP, on `web_server_base`, with the same rules as
  tang.
- **Not a DHCP server.** Everything on port 67/547 that is not a `BITLOCKER`
  key package is ignored (`ignored_count`, no reply), like JNKPU. A DHCP server
  that answers BOOTP clients on 67 must be set to DHCP-only, as the JNKPU fork
  recommends, or it and this component will fight over the segment.
- **Wi-Fi by default, wired optional.** MS-NKPU only needs the server on the
  client's L2 broadcast domain: the request is a DHCP broadcast, the reply is
  unicast. A Wi-Fi ESP32 on the same SSID/VLAN as the clients works — the
  JNKPU fork was verified with its server on Wi-Fi. The AP must flood the
  broadcast to the ESP32: no client isolation, no broadcast/multicast
  suppression. Caveats of the Wi-Fi setup, all operational rather than
  protocol: association takes seconds after a cold boot (the client retries,
  but the first requests can be missed), the ESP32 is 2.4 GHz only, and
  Wi-Fi plus RSA-2048 is harder on the power supply. A wired setup
  (`esp32_eth`) avoids all three; both are config, not code.
- **One RSA key, not a JWK set.** `/provision` takes one RSA JWK:
  `{"n": "...", "e": 65537, "d": "..."}`, base64url, 2048 bits only. The key is
  checked with `mbedtls_rsa_complete()` + `mbedtls_rsa_check_privkey()` at
  provision, like tang checks `d` against `x`/`y`. The cert thumbprint the
  client sends is ignored (single key pair, as in JNKPU); `/status` reports the
  SHA-1 of the modulus as a hint only.
- **No idle/max-active timers.** An NKPU server serves forever, like tangd or
  JNKPU.
- **The unlock pipeline runs in lwIP's tcpip thread** (`udp_recv` callback),
  not an httpd task: RSA-2048 decrypt + AES-CCM there is a few ms.
  `process_packet_()` takes the state mutex for the crypto only; the reply is
  sent from a socket bound to the reply port (68/546), so it looks like it
  comes from the DHCP server's port. RSA's MPI work runs on that thread's
  stack, which is the deepest in the firmware along with the activation task.
- **IPv4 replies only, for now.** The IPv6 listener parses and builds
  replies, but the send path needs an `AF_INET6` socket and is not wired up;
  an IPv6 client's request is logged and counted as a failed unlock. IPv4 is
  the protocol's normal transport.
- **Entities:** `unlock_count`, `unlock_failure_count`, `ignored_count`,
  `auth_failure_count`; `last_client` instead of `last_path`/`last_client_ip`;
  triggers `on_unlock(client, success)` and `on_rejected(client, reason)`.
  There is no `on_request`.

## Key handling

- **Off-device only,** like tang: the key never appears in YAML. It is
  generated with `openssl` and uploaded to `/provision` over plain HTTP on a
  trusted LAN.
- **Storage:** the `NKPU` NVS record in the `nkpu_server` namespace, format
  version 1 (plaintext) or 2 (PBKDF2-HMAC-SHA256 + AES-256-GCM under the
  activation password), same layout as tang's `TANG` record. Flash encryption
  and NVS encryption apply the same way; the component warns when a plaintext
  key sits in unencrypted NVS.
- **Wiping:** the private exponent is zeroed on deactivate/wipe
  (`mbedtls_platform_zeroize`), request bodies with the key use the wiping
  ArduinoJson allocator, and the activation password is wiped like tang's.
- The activation task (PBKDF2 on `/activate` with `require_password`) is the
  same 8 KB, priority-5, core-0 task as tang's.

## Testing plan

No device yet. What to check, in order, mirroring esp32-tang's steps:

1. `esphome config` on the three examples (this repo has no CI yet).
2. The host-side protocol test, `tests/host/run.py`: builds `nkpu_protocol.cpp`
   and `nkpu_crypto.cpp` for Linux against an ESP-IDF checkout's mbedTLS and
   simulates a client, the way JNKPU's `NkpuProtocolTest` does — option 43+125
   reassembly, RSA decrypt, all three errata, and a client that recovers CK
   from the reply.
3. On hardware: provision, then a synthetic client (scapy or a small script)
   sending a real BOOTP request on 67 and checking the reply packet
   byte-for-byte against JNKPU's `construct_payload`.
4. A real BitLocker client, following the JNKPU-standalone README's no-domain
   recipe (`certreq` + `certutil -grouppolicy -addstore FVE_NKP` + the seven
   `reg add` lines).
