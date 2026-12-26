# NKPU server — BitLocker Network Unlock on an ESP32, as an ESPHome component.

**esp32-nkpu** answers [BitLocker Network Unlock](https://msdn.microsoft.com/en-us/library/hh537327.aspx)
(MS-NKPU) requests on UDP 67/547, so Windows clients with a TPM, a wired network and PXE
boot can release their BitLocker keys over the network while they are on the trusted
network — no PIN, no recovery key, no domain, no Windows Server. It is the ESP32 sibling of
[esp32-tang](https://github.com/Stunkymonkey/esp32-tang/): the same key storage, activation and Home Assistant
machinery, with the MS-NKPU protocol ported from [JNKPU](https://github.com/iprice/JNKPU/).

> **Developed with LLMs.** This project — the ESPHome component, its tests and its
> documentation — was written with the help of large language models (OpenCode and Qwen4
> running on Bazalt). Host-side tests cover the protocol and the RSA/CCM round trip (see
> [tests/host](tests/host/README.md)); the NVS key store and the firmware itself have not
> run on a device. It is an experimental project that protects BitLocker network-unlock
> keys: read the code and the [design](docs/design.md) before you rely on it.

- **Protocol:** DHCPv4 (option 60 `BITLOCKER`, option 43 + option 125) and DHCPv6
  (options 16 + 17), with all three of the protocol's undocumented errata the JNKPU
  implementations carry: the 12-byte CK header, the 60-byte AES-CCM payload, and the MAC at
  the front.
- **Key from off-device:** one RSA-2048 key, generated with `openssl`, uploaded with
  `/provision`. The device never generates keys. RAM, NVS or NVS-with-password storage,
  like esp32-tang.
- **Management:** `/provision`, `/activate`, `/deactivate`, `/wipe`, `/status`, protected by
  an `admin_token` with the same backoff and lockout; Home Assistant entities, triggers,
  actions and conditions for all of it.
- **Wi-Fi by default, on the client's network.** The client's NKPU request is a DHCP
  *broadcast* on its own segment; the server only needs to be on the same L2 broadcast
  domain and answer unicast. The ESP32 must therefore be on the same SSID/VLAN as the
  BitLocker clients; the AP must flood the broadcast to it (no client isolation, no
  broadcast suppression). The examples use Wi-Fi; wired Ethernet (`esp32_eth`) is also
  supported for a more deterministic setup — see [docs/design.md](docs/design.md).

## Layout

```
components/nkpu_server/   the ESPHome component
  nkpu_protocol.h/.cpp    the DHCP packet layouts (JNKPU's dhcpv4/dhcpv6)
  nkpu_crypto.h/.cpp      RSA PKCS#1 v1.5, AES-256-CCM, key parsing (JNKPU's crypto)
  key_store.h/.cpp        NVS record + PBKDF2/AES-GCM (esp32-tang's)
  nkpu_server.h/.cpp      the component: state machine, listeners, unlock pipeline
  http_handler.h/.cpp     the management endpoints (esp32-tang's)
  __init__.py, entities, actions, conditions, buttons
example/                  the three key-storage setups + secrets template
client/                   Windows client: certificate template + setup/verify scripts
                          (translated from Alice Haap's JNKPU-standalone fork)
docs/client-setup.md      the client walkthrough, with origin and author notes
tests/host/               the protocol check without a device (see tests/host/README.md)
docs/design.md            what differs from esp32-tang, and the testing plan
```

## Quick start

```bash
cp example/secrets.yaml.example example/secrets.yaml   # then fill it in
esphome run example/nkpu-ram.yaml --device /dev/ttyUSB0
```

Generate the key, provision it, and point a BitLocker client at the network — the
[esp32-tang README](https://github.com/Stunkymonkey/esp32-tang/) covers the storage setups and the Home
Assistant side; [docs/design.md](docs/design.md) covers what differs here;
[docs/client-setup.md](docs/client-setup.md) is the Windows client walkthrough
(from the JNKPU-standalone fork, with its scripts in `client/`). The key itself:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out nkpu-key.pem
openssl pkcs8 -topk8 -nocrypt -in nkpu-key.pem -outform DER -out nkpu.key   # not PKCS#1!
# /provision takes one RSA JWK: n, e = 65537, d — base64url, from the PEM:
openssl rsa -in nkpu-key.pem -noout -text   # check "Private-Key: (2048 bit)"
```

> **Not run on hardware yet.** The protocol code is a direct port of JNKPU's packet layouts
> and crypto, checked by the host-side test in `tests/host/` against the same mbedTLS the
> ESP32 build uses; the lwIP and NVS wiring is not. See the testing plan in
> [docs/design.md](docs/design.md) before trusting it with a real disk.

## License

GPL-3.0-or-later, inherited from JNKPU. MS-NKPU is published under the Microsoft Open
Specifications Promise; JNKPU's README notes possible patent issues with commercial
redistribution.
