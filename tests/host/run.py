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

Dependencies: a C++ compiler, Python's `cryptography` package, and an
ESP-IDF checkout (set IDF_PATH, or pass --idf-path).
"""

import argparse
import base64
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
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
        if (c / "components" / "mbedtls").is_dir():
            return c
    sys.exit("No ESP-IDF found. Set IDF_PATH or pass --idf-path.")


def build(idf: Path, out_dir: Path, cc: str) -> Path:
    """Compiles the modules under test plus the test main, into one binary."""
    mbedtls = idf / "components" / "mbedtls"
    defines = [
        "-DMBEDTLS_CONFIG_FILE=<mbedtls_config.h>",
        "-DMBEDTLS_USER_CONFIG_FILE=<nkpu_test_config.h>",
    ]
    includes = [
        STUBS,
        COMPONENT,
        idf / "components" / "mbedtls" / "include",
        mbedtls,  # for the config headers
    ]

    binary = out_dir / "nkpu_test"
    cmd = [cc, "-std=c++17", "-O1", "-g"]
    for d in defines:
        cmd.append(f"-D{d[2:]}")
    for i in includes:
        cmd.append(f"-I{i}")
    cmd += [str(s) for s in SOURCES]

    # Link against the mbedTLS ESP-IDF ships. A plain checkout has no
    # prebuilt libraries, so build the crypto subset here from its sources.
    lib_dir = out_dir / "mbedcrypto"
    build_mbedcrypto(mbedtls, lib_dir, cc)
    cmd += [f"-L{lib_dir}", "-lmbedcrypto", "-o", str(binary)]

    print("Compiling the modules under test...")
    subprocess.run(cmd, check=True)
    return binary


def build_mbedcrypto(mbedtls: Path, out: Path, cc: str) -> None:
    """Compiles the mbedTLS files the test needs, straight from the sources.

    Only the subset the component touches: MPI, big integer helpers, RSA
    PKCS#1 v1.5, CCM, AES, GCM, SHA, MD, base64, platform_util, and their
    dependencies. Compiled one file at a time so a missing piece is obvious.
    """
    out.mkdir(parents=True, exist_ok=True)
    src = mbedtls
    files = [
        "library/bignum_core.c", "library/bignum_mod.c", "library/bignum_mod_raw.c",
        "library/mpi.c",
        "library/rsa.c", "library/rsa_internal.c",
        "library/ccm.c", "library/gcm.c", "library/aes.c", "library/aesni.c",
        "library/sha1.c", "library/sha256.c", "library/sha512.c", "library/md.c",
        "library/md_helper.c", "library/platform_util.c",
        "library/base64.c", "library/bn_mul.c", "library/bn_mult.c",
    ]
    objs = []
    for f in files:
        p = src / f
        if not p.is_file():
            continue
        obj = out / (p.stem + ".o")
        subprocess.run(
            [cc, "-c", "-O1", "-I" + str(src / "include"), "-I" + str(src),
             "-DMBEDTLS_CONFIG_FILE=<mbedtls_config.h>",
             "-DMBEDTLS_USER_CONFIG_FILE=<nkpu_test_config.h>",
             "-I" + str(STUBS), str(p), "-o", str(obj)],
            check=True,
        )
        objs.append(obj)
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