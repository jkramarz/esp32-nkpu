#!/usr/bin/env bash
# Runs the host protocol test against the mbedTLS that ships with ESP-IDF
# (the same library the ESP32 build uses), not the system packages. The
# modules under test are the component's own sources; the stubs stand in
# for the ESPHome headers.
set -eu
cd "$(dirname "$0")/../.."

IDF=${IDF_PATH:-$HOME/esp/esp-idf}
# Prefer the framework ESPHome already downloaded under
# C:\Users\lenwe\Documents\esphome\.esphome\idf\frameworks\<version>: same
# mbedTLS the real builds use. Visible in WSL as /mnt/c/...
ESPHOME_IDF=/mnt/c/Users/lenwe/Documents/esphome/.esphome/idf/frameworks
if [ -d "$ESPHOME_IDF" ]; then
  latest=$(ls "$ESPHOME_IDF" | sort -V | tail -1)
  [ -n "$latest" ] && IDF="$ESPHOME_IDF/$latest"
fi
MBEDTLS="$IDF/components/mbedtls/mbedtls"
if [ ! -f "$MBEDTLS/include/mbedtls/build_info.h" ]; then
  echo "No ESP-IDF mbedTLS at $MBEDTLS. Set IDF_PATH, or clone:"
  echo "  git clone --depth 1 --filter=blob:none --sparse --branch v5.3.2 https://github.com/espressif/esp-idf.git ~/esp/esp-idf"
  echo "  cd ~/esp/esp-idf && git sparse-checkout set components/mbedtls && git submodule update --init --depth 1 components/mbedtls"
  exit 1
fi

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
# The whole crypto stack: everything mbedTLS builds for libmbedcrypto on a
# host (no platform/entropy/PSA-driver files that need an RTOS or a
# hardware RNG). Compiled in parallel with xargs -P, one process per file,
# so a missing piece is obvious.
SRCS=$(ls "$MBEDTLS"/library/*.c | grep -v -E '/(hal|persistent|psa_crypto_se|hub_file)' )
JOBS=$(nproc)
printf 'Compiling the mbedTLS crypto stack (%d jobs)...\n' "$JOBS"
compile_one() {
  src="$1"
  f=$(basename "$src" .c)
  cc -c -O1 -g -std=c11 \
      -I "$MBEDTLS/include" -I "$MBEDTLS" -I "$MBEDTLS/library" \
      -DMBEDTLS_CONFIG_FILE="<mbedtls/mbedtls_config.h>" \
      "$src" -o "$OUT/obj/$f.o" || exit 1
}
export -f compile_one
export MBEDTLS OUT
for src in $SRCS; do
  printf '%s\n' "$src"
done | xargs -P "$JOBS" -I{} bash -c 'compile_one "$@"' _ {}
ar rcs "$OUT/libmbedcrypto.a" "$OUT"/obj/*.o

echo "Compiling the modules under test..."
g++ -std=c++17 -O1 -g \
    -I tests/host/stubs \
    -I components/nkpu_server \
    -I "$MBEDTLS/include" -I "$MBEDTLS" \
    -DMBEDTLS_CONFIG_FILE="<mbedtls/mbedtls_config.h>" \
    tests/host/main.cpp \
    components/nkpu_server/nkpu_protocol.cpp \
    components/nkpu_server/nkpu_crypto.cpp \
    "$OUT/libmbedcrypto.a" \
    -o "$OUT/nkpu_test"

echo "Running the client simulation..."
"$OUT/nkpu_test" "$OUT/key.json" "$OUT/adm.b64"