#!/bin/bash
# Renders the template for the academic relay and proves one TCP session.
# Requires an administrator password. Restores the previous public address.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
source=${SOURCE_OVPN:-/tmp/plan-audit/local/profiles/000-219.100.37.108.ovpn}
out=/tmp/vpngate-proof.ovpn
sock=/tmp/vpngate-proof.sock
log=/tmp/vpngate-proof.log
pidfile=/tmp/vpngate-proof.pid
render="$root/src-tauri/target/debug/render-config"

if [[ ! -f "$source" ]]; then
  echo "missing source profile: $source" >&2
  exit 1
fi
if [[ ! -x "$render" ]]; then
  (cd "$root/src-tauri" && "$HOME/.cargo/bin/cargo" build --bin render-config)
fi

rm -f "$sock" "$out" "$log" "$pidfile"
"$render" \
  --source "$source" \
  --out "$out" \
  --management "$sock" \
  --ip 219.100.37.108 \
  --port 443 \
  --proto tcp

grep -q "verify-x509-name opengw.net name" "$out"
grep -q "MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAw" "$out"
if grep -q "redirect-gateway" "$out"; then
  echo "rendered config contains redirect-gateway" >&2
  exit 1
fi

trace() { /usr/bin/curl -fsS --max-time 20 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^ip=/{print $2}'; }

before=$(trace)
echo "before $before"
sudo_run() {
  if sudo -n true 2>/dev/null; then
    sudo "$@"
  else
    /usr/bin/osascript -e "do shell script \"$*\" with administrator privileges"
  fi
}

# osascript joins arguments poorly, so the privileged path is a single script.
script=$(mktemp)
cat >"$script" <<EOF
#!/bin/bash
set -euo pipefail
rm -f "$sock"
/opt/homebrew/sbin/openvpn --config "$out" --log "$log" --writepid "$pidfile" --daemon vpngate-proof
for _ in \$(seq 1 40); do
  if grep -q "Initialization Sequence Completed" "$log" 2>/dev/null; then
    exit 0
  fi
  if grep -q "AUTH_FAILED" "$log" 2>/dev/null; then
    exit 2
  fi
  sleep 0.5
done
exit 1
EOF
chmod 700 "$script"
set +e
if sudo -n true 2>/dev/null; then
  sudo "$script"
  rc=$?
else
  /usr/bin/osascript -e "do shell script \"/bin/bash $(printf %q "$script")\" with administrator privileges"
  rc=$?
fi
set -e
if [[ $rc -ne 0 ]]; then
  echo "tunnel did not come up (rc=$rc)" >&2
  tail -n 40 "$log" 2>/dev/null || true
  exit "$rc"
fi

during=$(trace)
echo "during $during"
if [[ -z "$during" || "$during" == "$before" ]]; then
  echo "public address did not change" >&2
  sudo_run kill -TERM "$(cat "$pidfile")" || true
  exit 1
fi

sudo_run kill -TERM "$(cat "$pidfile")"
for _ in $(seq 1 20); do
  if ! sudo_run kill -0 "$(cat "$pidfile")" 2>/dev/null; then
    break
  fi
  sleep 0.3
done
sleep 1
after=$(trace)
echo "after $after"
if [[ "$after" != "$before" ]]; then
  echo "public address did not return" >&2
  exit 1
fi
if netstat -rn -f inet | awk 'NR>1 {print $1}' | grep -Eq '^(0/1|128\.0/1|0\.0\.0\.0/1|128\.0\.0\.0/1)$'; then
  echo "split default routes are still installed" >&2
  netstat -rn -f inet | head -n 30
  exit 1
fi
rm -f "$out" "$script"
echo "proof ok"
