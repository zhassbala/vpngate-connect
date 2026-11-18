#!/bin/bash
# Verify the bundled OpenVPN userspace transport on loopback without administrator privileges.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
engine=${1:-"$root/packaging/dist/engine/prefix/sbin/openvpn"}
worker=${2:-"$root/src-tauri/target/debug/directory-worker"}
[[ -x "$engine" && -x "$worker" ]] || { echo "Build the engine and directory-worker first." >&2; exit 1; }
[[ "$(id -u)" != 0 ]] || { echo "Run this test as an unprivileged user." >&2; exit 1; }
work=$(mktemp -d)
server=
client=
cleanup() {
    if [[ -n "$client" ]]; then kill "$client" 2>/dev/null || true; wait "$client" 2>/dev/null || true; fi
    if [[ -n "$server" ]]; then kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; fi
    rm -rf "$work"
}
trap cleanup EXIT
port=$(/usr/bin/python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=local-test-ca \
    -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
for role in server client; do
    /usr/bin/openssl req -newkey rsa:2048 -nodes -subj "/CN=local-test-$role" \
        -keyout "$work/$role.key" -out "$work/$role.csr" 2>/dev/null
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=%sAuth\n' "$role" > "$work/$role.ext"
    /usr/bin/openssl x509 -req -days 1 -in "$work/$role.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
        -CAcreateserial -extfile "$work/$role.ext" -out "$work/$role.pem" 2>/dev/null
done

cat > "$work/collector" <<'PY'
#!/usr/bin/python3
import os
import socket
import struct
from pathlib import Path

def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total >> 16) + (total & 65535)
    return (~total) & 65535

official_name = b"\x03www\x07vpngate\x03net\x00"
fixture_address = "93.184.216.34"
with socket.socket(fileno=int(os.environ["TUNTAP_SOCKET_FD"])) as link:
    link.settimeout(15)
    answered = False
    while True:
        packet = link.recv(1500)
        if len(packet) < 28 or packet[0] >> 4 != 4:
            continue
        address = socket.inet_ntoa(packet[16:20])
        header = (packet[0] & 0x0f) * 4
        port = int.from_bytes(packet[header+2:header+4], "big")
        if packet[9] == 17 and port == 53:
            assert address in ("9.9.9.9", "1.1.1.1"), "worker contacted an unexpected resolver"
            query = packet[header+8:]
            question = official_name + struct.pack("!HH", 1, 1)
            assert query[12:] == question, "worker requested an unexpected DNS name"
            if address == "9.9.9.9":
                continue  # Exercise fallback when the first resolver never responds.
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(fixture_address)
            dns = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + question + answer
            udp = struct.pack("!H", 53) + packet[header:header+2] + struct.pack("!HH", len(dns) + 8, 0)
            ip = struct.pack("!BBHHHBBH", 0x45, 0, 28 + len(dns), 1, 0, 64, 17, 0) + packet[16:20] + packet[12:16]
            ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
            link.send(ip + udp + dns)
            answered = True
        elif packet[9] == 6 and address == fixture_address and port == 443 and packet[header+13] & 2:
            assert answered, "worker dialed the fixture before resolving the hostname"
            Path(os.environ["VG_CAPTURE"]).touch()
            break
PY
chmod 700 "$work/collector"

network_state() {
    /usr/sbin/netstat -rn | awk '$1 == "default" || $1 == "0/1" || $1 == "128.0/1" {print $1, $2, $NF}'
    /usr/sbin/scutil --dns
}
network_state > "$work/before"

common=(--dev tun --route-noexec --ifconfig-noexec --script-security 2
        --ca "$work/ca.pem" --data-ciphers AES-128-CBC --cipher AES-128-CBC --auth SHA1)
"$engine" "${common[@]}" --dev-node "unix:$work/collector" --tls-server --dh none \
    --cert "$work/server.pem" --key "$work/server.key" --local 127.0.0.1 --port "$port" \
    --proto tcp-server --topology subnet --server 10.68.0.0 255.255.255.0 --setenv VG_CAPTURE "$work/captured" \
    > "$work/server.log" 2>&1 &
server=$!
for ((i=0; i<100; i++)); do
    if grep -q 'Listening for incoming TCP' "$work/server.log"; then break; fi
    sleep .05
done
if ! grep -q 'Listening for incoming TCP' "$work/server.log"; then
    cat "$work/server.log" >&2
    exit 1
fi
{
    cat <<CONFIG
client
dev tun
proto tcp
remote 127.0.0.1 $port
nobind
cipher AES-128-CBC
data-ciphers AES-128-CBC
auth SHA1
auth-nocache
connect-timeout 20
connect-retry-max 1
verb 3
verify-x509-name local-test-server name
remote-cert-tls server
CONFIG
    for kind in ca cert key; do
        echo "<$kind>"
        case "$kind" in
            ca) cat "$work/ca.pem" ;;
            cert) cat "$work/client.pem" ;;
            key) cat "$work/client.key" ;;
        esac
        echo "</$kind>"
    done
} > "$work/client.conf"
"$engine" --config stdin --dev-node "unix:$worker" \
    --script-security 2 --route-noexec --ifconfig-noexec --route-nopull \
    --pull-filter ignore setenv --pull-filter ignore dns --pull-filter ignore dhcp-option \
    --setenv VG_RESULT "$work/verified.csv" \
    < "$work/client.conf" > "$work/client.log" 2>&1 &
client=$!
for ((i=0; i<100; i++)); do
    if [[ -f "$work/captured" ]]; then break; fi
    sleep .15
done
if [[ ! -f "$work/captured" ]]; then
    cat "$work/server.log" "$work/client.log" >&2
    exit 1
fi
network_state > "$work/during"
diff -u "$work/before" "$work/during"
[[ ! -e "$work/verified.csv" ]]
echo "The worker resolved the official hostname using its backup resolver and sent its HTTPS TCP SYN through the OpenVPN packet socket. macOS default routes and DNS were unchanged."
