#!/usr/bin/env python3
"""Host-side protocol test for the ESPHome nkpu_server component.

Simulates a complete MS-NKPU client against the C++ protocol and crypto code,
the way JNKPU's NkpuProtocolTest does: option 43+125 reassembly, RSA decrypt,
all three protocol errata, AES-CCM, and a round trip in which the client
recovers the original CK from the reply. Runs unprivileged, no ESP32 needed.

Builds the two pure modules (nkpu_protocol.cpp, nkpu_crypto.cpp) for Linux
against the ESP-IDF's mbedTLS — the same one ESPHome uses — with the stubs in
tests/host/ taking the place of the ESPHome/ESP-IDF headers.

Usage (from this repository's root):

    python3 tests/host/run.py

Dependencies: C and C++ compilers, `ar`, Python's `cryptography` package,
and an ESP-IDF checkout (set IDF_PATH, or pass --idf-path).
"""

import argparse
import base64
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
COMPONENT = REPO / "components" / "nkpu_server"
STUBS = Path(__file__).resolve().parent / "stubs"

# The files under test and the test main; stubs stand in for the ESPHome
# headers they include.
SOURCES = [
    COMPONENT / "nkpu_protocol.cpp",
    COMPONENT / "nkpu_crypto.cpp",
    Path(__file__).resolve().parent / "main.cpp",
]


def find_idf(args_idf: str | None) -> Path:
    """Locates an ESP-IDF checkout with its mbedTLS."""
    candidates = []
    if args_idf:
        candidates.append(Path(args_idf))
    if os.environ.get("IDF_PATH"):
        candidates.append(Path(os.environ["IDF_PATH"]))
    candidates += [Path.home() / "esp" / "esp-idf", Path("/opt/esp-idf")]
    for c in candidates:
        if (c / "components" / "mbedtls" / "mbedtls").is_dir():
            return c
    sys.exit("No ESP-IDF found. Set IDF_PATH or pass --idf-path.")


def build(idf: Path, out_dir: Path, cc: str) -> Path:
    """Compiles the modules under test plus the test main, into one binary."""
    # The mbedTLS sources live one level deeper than the component wrapper:
    # <idf>/components/mbedtls/mbedtls.
    mbedtls = idf / "components" / "mbedtls" / "mbedtls"
    defines = [
        "-DMBEDTLS_CONFIG_FILE=<mbedtls/mbedtls_config.h>",
    ]
    includes = [
        STUBS,
        COMPONENT,
        mbedtls / "include",
        mbedtls,
    ]

    binary = out_dir / "nkpu_test"
    cmd = [cc, "-std=c++17", "-O1", "-g"]
    for d in defines:
        cmd.append(f"-D{d[2:]}")
    for i in includes:
        cmd.append(f"-I{i}")
    cmd += [str(s) for s in SOURCES]

    # Link against the mbedTLS ESP-IDF ships. A plain checkout has no
    # prebuilt libraries, so build the crypto stack here from its sources.
    lib_dir = out_dir / "mbedcrypto"
    build_mbedcrypto(mbedtls, lib_dir)
    cmd += [f"-L{lib_dir}", "-lmbedcrypto", "-o", str(binary)]

    print("Compiling the modules under test...")
    subprocess.run(cmd, check=True)
    return binary


def build_mbedcrypto(mbedtls: Path, out: Path) -> None:
    """Compiles mbedTLS's crypto stack from the ESP-IDF checkout's sources.

    Everything in library/ except the pieces that need an RTOS or a
    hardware RNG, in parallel, one process per file, so a missing piece is
    obvious. The 3.x sources are C: they go through a C compiler
    (cc -std=c11), not the C++ one -- g++ fails on, for example, bignum.c.
    """
    out.mkdir(parents=True, exist_ok=True)
    exclude = re.compile(r"/(hal|persistent|psa_crypto_se|hub_file)")
    sources = [p for p in sorted((mbedtls / "library").glob("*.c")) if not exclude.search(str(p))]
    print("Compiling the mbedTLS crypto stack (%d files)..." % len(sources))

    def compile_one(p: Path) -> None:
        obj = out / (p.stem + ".o")
        subprocess.run(
            ["cc", "-c", "-O1", "-g", "-std=c11",
             "-I" + str(mbedtls / "include"), "-I" + str(mbedtls), "-I" + str(mbedtls / "library"),
             "-DMBEDTLS_CONFIG_FILE=<mbedtls/mbedtls_config.h>",
             str(p), "-o", str(obj)],
            check=True)

    with ThreadPoolExecutor(max_workers=os.cpu_count()) as pool:
        list(pool.map(compile_one, sources))
    objs = [out / (p.stem + ".o") for p in sources]
    subprocess.run(["ar", "rcs", str(out / "libmbedcrypto.a"), *map(str, objs)], check=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--idf-path", help="path to an ESP-IDF checkout")
    ap.add_argument("--cc", default="g++", help="C++ compiler")
    ap.add_argument("--keep", action="store_true", help="keep the build directory")
    args = ap.parse_args()

    try:
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        sys.exit("The 'cryptography' package is needed: pip install cryptography")

    idf = find_idf(args.idf_path)
    tmp = Path(tempfile.mkdtemp(prefix="nkpu-test-"))
    try:
        # --- The client half, in Python ---
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = key.private_numbers()
        n = numbers.public_numbers.n.to_bytes(256, "big")
        d = numbers.d.to_bytes(256, "big")

        ck = bytes(range(0x11, 0x31))
        sk = bytes(range(0xA0, 0xC0))
        plaintext = ck + sk
        ciphertext = key.public_key().encrypt(plaintext, padding.PKCS1v15())
        assert len(ciphertext) == 256

        key_json = tmp / "key.json"
        key_json.write_text(
            '{"n": "%s", "d": "%s", "e": 65537}\n'
            % (base64.urlsafe_b64encode(n).decode(), base64.urlsafe_b64encode(d).decode())
        )
        adm_path = tmp / "adm.b64"
        adm_path.write_text(base64.urlsafe_b64encode(ciphertext).decode())

        # --- The server half: the modules under test ---
        binary = build(idf, tmp, args.cc)
        print("Running the client simulation...")
        subprocess.run([str(binary), str(key_json), str(adm_path)], check=True)
        print("OK: the protocol round trip works.")
    finally:
        if args.keep:
            print(f"Build directory kept: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()