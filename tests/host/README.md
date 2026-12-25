# Host tests: the NKPU protocol check, without a device.

`run.py` builds the two pure modules of the component —
`nkpu_protocol.cpp` (the DHCP packet layouts) and `nkpu_crypto.cpp` (RSA
PKCS#1 v1.5, AES-256-CCM) — for Linux, against the mbedTLS from an ESP-IDF
checkout (the same library the ESP32 build uses), with the stubs in
`stubs/` standing in for the ESPHome headers. Then it simulates a complete
MS-NKPU client, the way JNKPU's `NkpuProtocolTest` does:

- generates an RSA-2048 key with Python's `cryptography`,
- encrypts CK+SK the way the client does (PKCS#1 v1.5, 256 bytes),
- builds the DHCPv4 request with option 43 + 125,
- runs the component's parser, RSA decrypt, CK header (erratum 1), AES-CCM
  (erratum 2: 60 bytes) and MAC reordering (erratum 3),
- checks the reply packet byte-for-byte, and
- verifies the reply the way a BitLocker client would, recovering the
  original CK.

It also feeds the parser malformed packets — truncation, a bad magic
cookie, a missing END, a missing BITLOCKER marker — and the RSA decrypt a
wrong-length and a garbage ciphertext; every one must be refused, never
parsed or decrypted into something. These are the same cases the JNKPU
Rust port's test suite covers.

## Running

```bash
python3 tests/host/run.py --idf-path ~/esp/esp-idf
# or, inside esp32-tang's dev shell, which has ESP-IDF:
cd ../esp32-tang && nix develop -c bash -c 'cd ../esp32-nkpu && python3 tests/host/run.py'
```

Needs C and C++ compilers, `ar`, Python's `cryptography`, and an ESP-IDF
checkout (its `components/mbedtls` is built from source by the test). On a
NixOS host,
`nix shell nixpkgs#gcc nixpkgs#python3` plus the flake's `esp-idf-full` works;
inside esp32-tang's `nix develop`, `IDF_PATH` is already set.

## What it proves

The whole crypto chain and both packet layouts, without touching Windows or
an ESP32 — the same claim JNKPU's test makes for its Java code. It also runs
the parser against malformed packets, the way JNKPU's Rust port tests them:
truncation, a bad magic cookie, a missing END, a missing BITLOCKER marker,
and garbage ciphertexts that must fail the padding check. It does not prove
the lwIP wiring (`nkpu_server.cpp`), the NVS store, or the HTTP handler;
those need a device.