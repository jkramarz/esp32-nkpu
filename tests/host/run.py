#!/usr/bin/env python3
"""Host-side protocol test for the ESPHome nkpu_server component.

Simulates a complete MS-NKPU client against the C++ protocol and crypto code,
the way JNKPU's NkpuProtocolTest does: option 43+125 reassembly, RSA decrypt,
all three protocol errata, AES-CCM, and a round trip in which the client
recovers the original CK from the reply. Runs unprivileged, no ESP32 needed.

Builds the two pure modules (nkpu_protocol.cpp, nkpu_crypto.cpp) for Linux
against mbedTLS 4.1.1 -- the version ESPHome 2026.12's default ESP-IDF 6.1.1
framework ships, so the test runs the same crypto generation the firmware
does -- with the stubs in tests/host/ taking the place of the ESPHome/ESP-IDF
headers. mbedTLS 3.x checkouts are rejected: the component dropped them.

Usage (from this repository's root):

    python3 tests/host/run.py

Dependencies: C and C++ compilers, `ar`, Python's `cryptography` package, and
mbedTLS 4.x sources -- by default the ESPHome framework cache
(~/.cache/esphome/idf/frameworks/<version>, laid out like an ESP-IDF
checkout), or an ESP-IDF 6 checkout via --idf-path / IDF_PATH.
"""

import argparse
import base64
import os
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

# mbedTLS 4.x has no library/ directory; the sources live across
# tf-psa-crypto/{drivers/builtin,extras,utilities,platform}. This is the set
# the component's crypto needs: RSA + the bignum stack, AES-CCM/GCM, the MD
# dispatcher with the hashes, and the cipher families the baseline config
# enables (chacha20/poly1305, aria, camellia, aesni), plus the oid/asn1/
# base64/constant-time/platform/PSA-error-table helpers they pull in. Not a
# glob: everything else needs an RTOS, a full PSA core or hardware.
def mbedtls_sources(tf: Path) -> list[Path]:
    builtin = tf / "drivers" / "builtin" / "src"
    return [
        builtin / "aesni.c",
        builtin / "rsa.c",
        builtin / "rsa_alt_helpers.c",
        builtin / "bignum.c",
        builtin / "bignum_core.c",
        builtin / "bignum_mod.c",
        builtin / "bignum_mod_raw.c",
        builtin / "aes.c",
        builtin / "aria.c",
        builtin / "camellia.c",
        builtin / "block_cipher.c",
        builtin / "cipher.c",
        builtin / "cipher_wrap.c",
        builtin / "ccm.c",
        builtin / "gcm.c",
        builtin / "chacha20.c",
        builtin / "chachapoly.c",
        builtin / "poly1305.c",
        builtin / "psa_util_internal.c",
        builtin / "md5.c",
        builtin / "ripemd160.c",
        builtin / "sha1.c",
        builtin / "sha256.c",
        builtin / "sha3.c",
        builtin / "sha512.c",
        tf / "extras" / "md.c",
        tf / "utilities" / "asn1parse.c",
        tf / "utilities" / "asn1write.c",
        tf / "utilities" / "base64.c",
        tf / "utilities" / "constant_time.c",
        tf / "utilities" / "oid.c",
        tf / "platform" / "platform.c",
        tf / "platform" / "platform_util.c",
    ]


def find_mbedtls(args_idf: str | None) -> Path:
    """Locates mbedTLS 4.x sources: <root>/components/mbedtls/mbedtls with a
    tf-psa-crypto/ directory (the 4.x marker). An ESP-IDF 6 checkout and an
    ESPHome-cached framework both qualify."""
    candidates = []
    if args_idf:
        candidates.append(Path(args_idf))
    if os.environ.get("IDF_PATH"):
        candidates.append(Path(os.environ["IDF_PATH"]))
    cache = Path.home() / ".cache" / "esphome" / "idf" / "frameworks"
    if cache.is_dir():
        candidates += sorted(cache.glob("*"), reverse=True)
    for c in candidates:
        m = c / "components" / "mbedtls" / "mbedtls"
        if (m / "tf-psa-crypto").is_dir():
            return m
    sys.exit(
        "No mbedTLS 4.x sources found. The ESPHome framework cache "
        "(~/.cache/esphome/idf/frameworks/<version>) works out of the box, or "
        "pass --idf-path / set IDF_PATH to an ESP-IDF 6 checkout; mbedTLS "
        "3.x is no longer supported."
    )


def include_dirs(mbedtls: Path) -> list[Path]:
    """The framework's own include order (components/mbedtls/CMakeLists.txt):
    port overrides first, then the wrapper's build_info/mbedtls_config, then
    the tf-psa-crypto public and builtin-private headers, then the private
    source directories the 4.x sources include from ("tf_psa_crypto_common.h"
    from core/, "md_psa.h" from builtin/src/, ... --
    TF_PSA_CRYPTO_PRIVATE_INCLUDE_DIRS)."""
    tf = mbedtls / "tf-psa-crypto"
    return [
        mbedtls.parent / "port" / "include",
        mbedtls / "include",
        tf / "include",
        tf / "drivers" / "builtin" / "include",
        tf / "core",
        tf / "dispatch",
        tf / "extras",
        tf / "platform",
        tf / "utilities",
        tf / "drivers" / "builtin" / "src",
    ]


# The baseline 4.x config already enables every legacy module the component
# uses (psa/crypto_config.h and crypto_adjust_config_enable_builtins.h turn
# them on, and tf-psa-crypto/build_info.h follows through on dependencies),
# so no module macros are passed. The sdkconfig.h stub in tests/host/stubs/
# satisfies the ESP-IDF port headers, whose CONFIG_* accelerator guards then
# evaluate as 0 and the software paths are used.
DEFINES = [
    "MBEDTLS_CONFIG_FILE=<mbedtls/mbedtls_config.h>",
]


def build(mbedtls: Path, out_dir: Path, cc: str) -> Path:
    """Compiles the modules under test plus the test main, into one binary."""
    binary = out_dir / "nkpu_test"
    cmd = [cc, "-std=c++17", "-O1", "-g"]
    for d in DEFINES:
        cmd.append(f"-D{d}")
    for i in [STUBS, COMPONENT, *include_dirs(mbedtls)]:
        cmd.append(f"-I{i}")
    cmd += [str(s) for s in SOURCES]

    # A plain checkout has no prebuilt libraries, so build the crypto stack
    # here from its sources.
    lib_dir = out_dir / "mbedcrypto"
    build_mbedcrypto(mbedtls, lib_dir)
    cmd += [f"-L{lib_dir}", "-lmbedcrypto", "-o", str(binary)]

    print("Compiling the modules under test...")
    subprocess.run(cmd, check=True)
    return binary


def build_mbedcrypto(mbedtls: Path, out: Path) -> None:
    """Compiles the mbedTLS 4.x sources the test links against.

    In parallel, one process per file, so a missing piece is obvious. The
    4.x sources are C: they go through a C compiler (cc -std=c11), not the
    C++ one. Object names keep the path below mbedtls/ so files from
    different directories cannot collide.
    """
    out.mkdir(parents=True, exist_ok=True)
    sources = mbedtls_sources(mbedtls / "tf-psa-crypto")
    includes = [STUBS, *include_dirs(mbedtls)]
    print("Compiling the mbedTLS crypto stack (%d files)..." % len(sources))

    def compile_one(p: Path) -> None:
        obj = out / (str(p.relative_to(mbedtls)).replace(os.sep, "_") + ".o")
        cmd = ["cc", "-c", "-O1", "-g", "-std=c11"]
        for i in includes:
            cmd.append("-I" + str(i))
        for d in DEFINES:
            cmd.append("-D" + d)
        cmd += [str(p), "-o", str(obj)]
        subprocess.run(cmd, check=True)

    with ThreadPoolExecutor(max_workers=os.cpu_count()) as pool:
        list(pool.map(compile_one, sources))
    objs = sorted(out.glob("*.o"))
    subprocess.run(["ar", "rcs", str(out / "libmbedcrypto.a"), *map(str, objs)], check=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--idf-path", help="path to an ESP-IDF 6 checkout (or an ESPHome framework directory)")
    ap.add_argument("--cc", default="g++", help="C++ compiler")
    ap.add_argument("--keep", action="store_true", help="keep the build directory")
    args = ap.parse_args()

    try:
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
    except ImportError:
        sys.exit("The 'cryptography' package is needed: pip install cryptography")

    mbedtls = find_mbedtls(args.idf_path)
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
        binary = build(mbedtls, tmp, args.cc)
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