#!/bin/bash
# Runs as root. Connects with the rendered configs, samples DNS while the
# academic tunnel is up, retries that host after 60 seconds, and always tears down.
set -u

report=/tmp/vpngate-experiment-report.txt
log=/tmp/vpngate-openvpn.log
pidfile=/tmp/vpngate-openvpn.pid
openvpn=/opt/homebrew/sbin/openvpn

trace() {
  /usr/bin/curl -fsS --max-time 20 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^ip=/{print $2}'
}

routes_left() {
  /usr/sbin/netstat -rn -f inet | awk 'NR>1 {print $1}' | grep -Eq '^(0/1|128\.0/1|0\.0\.0\.0/1|128\.0\.0\.0/1)$'
}

stop_tunnel() {
  if [[ -f "$pidfile" ]]; then
    kill -TERM "$(cat "$pidfile")" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      kill -0 "$(cat "$pidfile")" 2>/dev/null || break
      sleep 0.3
    done
    kill -KILL "$(cat "$pidfile")" 2>/dev/null || true
    rm -f "$pidfile"
  fi
  sleep 1
}

cleanup() {
  stop_tunnel
  rm -f /tmp/vpngate-sessions/*.rendered /tmp/vpngate-openvpn.log
}
trap cleanup EXIT

: >"$report"
echo "before_ip $(trace)" | tee -a "$report"
echo "---- dns before ----" >>"$report"
scutil --dns >>"$report"

connect_one() {
  local name=$1
  local config=$2
  local hold=$3
  rm -f "$log" /tmp/vpngate-mgmt.sock
  echo "==== $name ====" | tee -a "$report"
  "$openvpn" --config "$config" --log "$log" --writepid "$pidfile" --daemon "vpngate-$name"
  local rc=1
  for _ in $(seq 1 40); do
    if grep -q "Initialization Sequence Completed" "$log" 2>/dev/null; then
      rc=0
      break
    fi
    if grep -q "AUTH_FAILED" "$log" 2>/dev/null; then
      rc=2
      break
    fi
    if grep -q "process exiting" "$log" 2>/dev/null; then
      rc=3
      break
    fi
    sleep 0.5
  done
  echo "connect_rc $rc" | tee -a "$report"
  if [[ $rc -eq 0 ]]; then
    echo "during_ip $(trace)" | tee -a "$report"
    if [[ "$hold" -gt 0 ]]; then
      sleep "$hold"
      echo "---- dns during ----" >>"$report"
      scutil --dns >>"$report"
      echo "---- dig during ----" >>"$report"
      /usr/bin/dig +time=3 +tries=1 example.com A >>"$report" 2>&1 || true
    fi
  else
    tail -n 30 "$log" >>"$report" 2>/dev/null || true
  fi
  stop_tunnel
  sleep 1
  echo "after_ip $(trace)" | tee -a "$report"
  if routes_left; then
    echo "routes_left yes" | tee -a "$report"
  else
    echo "routes_left no" | tee -a "$report"
  fi
  echo "---- dns after ----" >>"$report"
  scutil --dns >>"$report"
  return 0
}

if [[ -f /tmp/vpngate-sessions/volunteer.rendered ]]; then
  connect_one volunteer /tmp/vpngate-sessions/volunteer.rendered 0
fi

if [[ -f /tmp/vpngate-sessions/academic.rendered ]]; then
  connect_one academic /tmp/vpngate-sessions/academic.rendered 30
  echo "waiting 60s" | tee -a "$report"
  sleep 60
  connect_one academic-retry /tmp/vpngate-sessions/academic.rendered 0
fi

echo "done" | tee -a "$report"
