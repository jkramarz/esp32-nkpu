# Validate the esp32-nkpu example configurations with ESPHome.
#
# Runs `esphome config` (via uvx) on each example under example/, using the
# examples' own secrets (the example secrets.yaml.example is copied to
# secrets.yaml if missing, with placeholder values, since the examples only
# need the file to exist for `config` validation — no device is contacted).
set -eu
cd "$(dirname "$0")/.."

EX=$PWD/example

for yaml in "$EX"/nkpu-*.yaml; do
  name=$(basename "$yaml")
  echo "=== $name ==="
  # The examples reference !secret values from a secrets.yaml next to the
  # config; provide one with dummies if missing. No device is contacted.
  if [ ! -f "$EX/secrets.yaml" ] || grep -q 'AAAAAAAA' "$EX/secrets.yaml"; then
    # A real random key, not the all-zeros placeholder ESPHome rejects.
    key=$(openssl rand -base64 32)
    cat > "$EX/secrets.yaml" <<EOF
wifi_ssid: "placeholder"
wifi_password: "placeholder"
api_encryption_key: "$key"
ota_password: "placeholder"
nkpu_admin_token: "placeholder"
EOF
  fi
  uvx esphome config "$EX/$name" 2>&1 | tail -25
done