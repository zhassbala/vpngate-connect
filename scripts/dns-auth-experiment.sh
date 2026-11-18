#!/bin/bash
# Probes the live directory, renders our template, then asks for an administrator
# password once and runs the tunnel measurements.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
export PATH="$HOME/.cargo/bin:$PATH"
session=/tmp/vpngate-sessions
render="$root/src-tauri/target/debug/render-config"
rm -rf "$session"
mkdir -p "$session"

python3 -u "$root/scripts/prepare-sessions.py"
if [[ ! -x "$render" ]]; then
  cargo build --manifest-path "$root/src-tauri/Cargo.toml" --bin render-config
fi

render_one() {
  local label=$1
  local meta ip port proto
  meta=$(cat "$session/$label.txt")
  ip=$(echo "$meta" | awk '{print $1}')
  port=$(echo "$meta" | awk '{print $2}')
  proto=$(echo "$meta" | awk '{print $3}')
  "$render" \
    --source "$session/$label.ovpn" \
    --out "$session/$label.rendered" \
    --management /tmp/vpngate-mgmt.sock \
    --ip "$ip" --port "$port" --proto "$proto"
  if grep -q "redirect-gateway" "$session/$label.rendered"; then
    echo "rendered $label contains redirect-gateway" >&2
    exit 1
  fi
  grep -q "verify-x509-name opengw.net name" "$session/$label.rendered"
  grep -q "MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAw" "$session/$label.rendered"
  rm -f "$session/$label.ovpn"
}

[[ -f "$session/academic.txt" ]] && render_one academic
[[ -f "$session/volunteer.txt" ]] && render_one volunteer

cp "$root/scripts/root-sessions.sh" /tmp/vpngate-root-sessions.sh
chmod 700 /tmp/vpngate-root-sessions.sh
osascript <<'EOF'
with timeout of 900 seconds
  do shell script "/bin/bash /tmp/vpngate-root-sessions.sh" with administrator privileges
end timeout
EOF
echo "----- report -----"
cat /tmp/vpngate-experiment-report.txt
