# Validate the esp32-nkpu example configurations with ESPHome.
#
# Runs `esphome config` on each example under esphome/, using the examples'
# own secrets (the example secrets.yaml.example is copied to secrets.yaml if
# missing, with placeholder values, since the examples only need the file to
# exist for `config` validation — no device is contacted).
set -eu
cd "$(dirname "$0")/../.."

ESP_DIR=/mnt/c/Users/lenwe/Documents/esphome
EX=$ESP_DIR/../esp32-nkpu/example
if [ ! -d "$EX" ]; then
  EX=/mnt/c/Users/lenwe/Documents/esp32-nkpu/example
fi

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
  (cd "$ESP_DIR" && uvx esphome config "$EX/$name" 2>&1 | tail -25)
done