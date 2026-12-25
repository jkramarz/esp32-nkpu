#!/usr/bin/env bash
# Inspects the ESP-IDF mbedTLS API the component uses.
set -eu
M=~/esp/esp-idf/components/mbedtls/mbedtls
echo "version:"
grep -n 'MBEDTLS_VERSION_STRING ' "$M/include/mbedtls/build_info.h"
echo "rsa_pkcs1_decrypt signature:"
n=$(grep -n 'int mbedtls_rsa_pkcs1_decrypt(' "$M/include/mbedtls/rsa.h" | head -1 | cut -d: -f1)
sed -n "${n},$((n+8))p" "$M/include/mbedtls/rsa.h"
echo "rsa_init signature:"
n=$(grep -n 'void mbedtls_rsa_init(' "$M/include/mbedtls/rsa.h" | head -1 | cut -d: -f1)
sed -n "${n},$((n+4))p" "$M/include/mbedtls/rsa.h"
echo "PKCS1_V15 / RSA_PKCS_V15:"
grep -rn 'define MBEDTLS_PKCS1_V15\|define MBEDTLS_RSA_PKCS_V15' "$M/include/mbedtls/" | head -4