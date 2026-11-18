#!/usr/bin/env python3
"""Download the VPN Gate CSV, probe a few relays, and write render-config inputs."""

import base64
import csv
import io
import os
import select
import socket
import struct
import time
import urllib.request

OUT = os.environ.get("SESSION_DIR", "/tmp/vpngate-sessions")
os.makedirs(OUT, exist_ok=True)


def fetch():
    for url in (
        "https://www.vpngate.net/api/iphone/",
        "http://www.vpngate.net/api/iphone/",
    ):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "VPNGateConnect/0.1"})
            with urllib.request.urlopen(req, timeout=8) as response:
                if response.status != 200:
                    continue
                return response.read().decode("utf-8", "replace"), url
        except Exception as err:
            print(f"fetch {url} failed: {err}")
    raise SystemExit("could not download the directory")


def probe(ip, port, proto):
    packet = bytes([0x38]) + os.urandom(8) + b"\x00" * 5
    started = time.monotonic()
    sock = None
    try:
        if proto == "tcp":
            sock = socket.create_connection((ip, int(port)), 2)
            sock.settimeout(2)
            sock.sendall(struct.pack(">H", len(packet)) + packet)
            header = sock.recv(2)
            if len(header) < 2:
                return None
            needed = struct.unpack(">H", header)[0]
            body = sock.recv(min(needed, 512))
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            sock.sendto(packet, (ip, int(port)))
            ready, _, _ = select.select([sock], [], [], 2)
            if not ready:
                return None
            body, _ = sock.recvfrom(512)
        if body and (body[0] >> 3) == 8:
            return int((time.monotonic() - started) * 1000)
    except Exception:
        return None
    finally:
        if sock is not None:
            sock.close()
    return None


def main():
    body, url = fetch()
    print(f"directory {url} bytes {len(body)}")
    rows = []
    for line in body.splitlines():
        if not line or line[0] in "*#":
            continue
        fields = next(csv.reader(io.StringIO(line)))
        if len(fields) != 15:
            continue
        try:
            text = base64.b64decode(fields[14]).decode("utf-8", "replace")
        except Exception:
            continue
        proto = ""
        remote = ""
        port = ""
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or line[0] in ";<":
                continue
            parts = line.split()
            if parts[:1] == ["proto"] and len(parts) > 1 and parts[1].startswith(("tcp", "udp")):
                proto = "tcp" if parts[1].startswith("tcp") else "udp"
            elif parts[:1] == ["remote"] and len(parts) >= 3:
                remote = parts[1]
                port = parts[2]
        if not proto or not remote:
            continue
        if remote != fields[1]:
            continue
        rows.append(
            {
                "hostname": fields[0],
                "ip": fields[1],
                "score": int(fields[2] or 0),
                "country": fields[6],
                "proto": proto,
                "port": port,
                "text": text,
            }
        )
    rows.sort(key=lambda row: row["score"], reverse=True)
    # The highest scores can all be one protocol. Keep four of each so a dead
    # UDP cohort cannot hide the TCP relays.
    shortlist = []
    counts = {"tcp": 0, "udp": 0}
    for row in rows:
        if counts.get(row["proto"], 0) >= 4:
            continue
        counts[row["proto"]] = counts.get(row["proto"], 0) + 1
        shortlist.append(row)
        if len(shortlist) == 8:
            break
    picked = []
    for row in shortlist:
        rtt = probe(row["ip"], row["port"], row["proto"])
        print(f"probe {row['hostname']} {row['ip']}:{row['port']}/{row['proto']} {rtt}", flush=True)
        if rtt is not None:
            row["rtt"] = rtt
            picked.append(row)
    academic = next((row for row in picked if row["ip"].startswith("219.100.37.")), None)
    volunteer = next((row for row in picked if not row["ip"].startswith("219.100.37.")), None)
    if academic is None:
        raise SystemExit("no academic relay answered")
    for label, row in (("academic", academic), ("volunteer", volunteer)):
        if row is None:
            print(f"no {label}")
            continue
        path = os.path.join(OUT, f"{label}.ovpn")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(row["text"])
        os.chmod(path, 0o600)
        meta = os.path.join(OUT, f"{label}.txt")
        with open(meta, "w", encoding="utf-8") as handle:
            handle.write(f"{row['ip']} {row['port']} {row['proto']} {row['hostname']}\n")
        print(f"wrote {label} {row['hostname']} {row['ip']}:{row['port']}/{row['proto']}")


if __name__ == "__main__":
    main()
