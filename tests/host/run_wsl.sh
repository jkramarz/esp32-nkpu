#!/usr/bin/env bash
# Runs the host protocol test against mbedTLS 4.1.1 -- the version ESPHome
# 2026.12's default ESP-IDF 6.1.1 framework ships, so the test exercises the
# same crypto generation the firmware does. The modules under test are the
# component's own sources; the stubs stand in for the ESPHome headers.
set -eu
cd "$(dirname "$0")/../.."

# mbedTLS 4.x sources: an ESP-IDF 6 checkout via IDF_PATH, else the ESPHome
# framework cache (laid out like a checkout). The tf-psa-crypto directory is
# the 4.x marker; 3.x checkouts are rejected.
find_mbedtls() {
  local c m
  if [ -n "${IDF_PATH:-}" ]; then
    m="$IDF_PATH/components/mbedtls/mbedtls"
    [ -d "$m/tf-psa-crypto" ] && { printf '%s\n' "$m"; return 0; }
  fi
  for c in "$HOME"/.cache/esphome/idf/frameworks/*/; do
    m="${c}components/mbedtls/mbedtls"
    [ -d "$m/tf-psa-crypto" ] && { printf '%s\n' "$m"; return 0; }
  done
  return 1
}
if ! MBEDTLS=$(find_mbedtls); then
  echo "No mbedTLS 4.x sources found. The ESPHome framework cache"
  echo "(~/.cache/esphome/idf/frameworks/<version>) works out of the box, or"
  echo "set IDF_PATH to an ESP-IDF 6 checkout; mbedTLS 3.x is no longer supported."
  exit 1
fi
TF="$MBEDTLS/tf-psa-crypto"
BUILTIN="$TF/drivers/builtin/src"

OUT=$(mktemp -d /tmp/nkpu-test-XXXXXX)
if [ "${1:-}" = "--keep" ]; then
  echo "keeping $OUT"
else
  trap 'rm -rf "$OUT"' EXIT
fi

echo "mbedTLS version:"
grep 'MBEDTLS_VERSION_STRING ' "$MBEDTLS/include/mbedtls/build_info.h"

echo "Generating the test key and ciphertext..."
python3 - "$OUT" <<'EOF'
import base64, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import padding, rsa

out = Path(sys.argv[1])
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
n = key.private_numbers().public_numbers.n.to_bytes(256, "big")
d = key.private_numbers().d.to_bytes(256, "big")
ck = bytes(range(0x11, 0x31))
sk = bytes(range(0xA0, 0xC0))
ciphertext = key.public_key().encrypt(ck + sk, padding.PKCS1v15())
assert len(ciphertext) == 256
b64 = lambda x: base64.urlsafe_b64encode(x).decode()
(out / "key.json").write_text('{"n": "%s", "d": "%s", "e": 65537}\n' % (b64(n), b64(d)))
(out / "adm.b64").write_text(b64(ciphertext))
EOF

echo "Compiling the mbedTLS crypto stack..."
mkdir -p "$OUT/obj"
# mbedTLS 4.x has no library/ directory; the sources live across
# tf-psa-crypto/{drivers/builtin,extras,utilities,platform}. This is the set
# the component's crypto needs: RSA + the bignum stack, AES-CCM/GCM, the MD
# dispatcher with the hashes, and the cipher families the baseline config
# enables (chacha20/poly1305, aria, camellia, aesni), plus the oid/asn1/
# base64/constant-time/platform/PSA-error-table helpers they pull in. The
# baseline config enables the modules itself; the sdkconfig.h stub in
# tests/host/stubs/ satisfies the ESP-IDF port headers. Compiled in parallel
# with xargs -P, one process per file, so a missing piece is obvious.
SRCS="
$BUILTIN/aes.c
$BUILTIN/aesni.c
$BUILTIN/aria.c
$BUILTIN/bignum.c
$BUILTIN/bignum_core.c
$BUILTIN/bignum_mod.c
$BUILTIN/bignum_mod_raw.c
$BUILTIN/block_cipher.c
$BUILTIN/camellia.c
$BUILTIN/ccm.c
$BUILTIN/chacha20.c
$BUILTIN/chachapoly.c
$BUILTIN/cipher.c
$BUILTIN/cipher_wrap.c
$BUILTIN/gcm.c
$BUILTIN/md5.c
$BUILTIN/poly1305.c
$BUILTIN/psa_util_internal.c
$BUILTIN/ripemd160.c
$BUILTIN/rsa.c
$BUILTIN/rsa_alt_helpers.c
$BUILTIN/sha1.c
$BUILTIN/sha256.c
$BUILTIN/sha3.c
$BUILTIN/sha512.c
$TF/extras/md.c
$TF/utilities/asn1parse.c
$TF/utilities/asn1write.c
$TF/utilities/base64.c
$TF/utilities/constant_time.c
$TF/utilities/oid.c
$TF/platform/platform.c
$TF/platform/platform_util.c
"
JOBS=$(nproc)
INCS="-Itests/host/stubs -I$MBEDTLS/../port/include -I$MBEDTLS/include -I$TF/include -I$TF/drivers/builtin/include -I$TF/core -I$TF/dispatch -I$TF/extras -I$TF/platform -I$TF/utilities -I$BUILTIN"
printf 'Compiling the mbedTLS crypto stack (%d jobs)...\n' "$JOBS"
compile_one() {
  src="$1"
  f=$(basename "$src" .c)
  cc -c -O1 -g -std=c11 \
      $INCS \
      -DMBEDTLS_CONFIG_FILE="<mbedtls/mbedtls_config.h>" \
      "$src" -o "$OUT/obj/$f.o" || exit 1
}
export -f compile_one
export INCS OUT
printf '%s\n' $SRCS | xargs -P "$JOBS" -I{} bash -c 'compile_one "$@"' _ {}
ar rcs "$OUT/libmbedcrypto.a" "$OUT"/obj/*.o

echo "Compiling the modules under test..."
g++ -std=c++17 -O1 -g \
    -I tests/host/stubs \
    -I components/nkpu_server \
    $INCS \
    -DMBEDTLS_CONFIG_FILE="<mbedtls/mbedtls_config.h>" \
    tests/host/main.cpp \
    components/nkpu_server/nkpu_protocol.cpp \
    components/nkpu_server/nkpu_crypto.cpp \
    "$OUT/libmbedcrypto.a" \
    -o "$OUT/nkpu_test"

echo "Running the client simulation..."
"$OUT/nkpu_test" "$OUT/key.json" "$OUT/adm.b64"