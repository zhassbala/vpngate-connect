#!/usr/bin/env python3
"""Talks to the root helper as the console user. Two connects, no password."""

import base64
import json
import socket
import subprocess
import time

SOCK = "/var/run/app.vpngateconnect/helper.sock"


def nameservers():
    text = subprocess.check_output(["/usr/sbin/scutil", "--dns"], text=True)
    return [line.strip() for line in text.splitlines() if "nameserver[0]" in line][:4]


def public_ip():
    text = subprocess.check_output(
        ["/usr/bin/curl", "-fsS", "--max-time", "20", "https://1.1.1.1/cdn-cgi/trace"],
        text=True,
    )
    for line in text.splitlines():
        if line.startswith("ip="):
            return line.split("=", 1)[1].strip()
    return ""


def load_target():
    import os
    from pathlib import Path

    raw = json.loads(
        (Path.home() / "Library/Application Support/VPN Gate Connect/state.json").read_text()
    )
    for line in raw["csv"].splitlines():
        if not line or line[0] in "*#":
            continue
        ip = line.split(",")[1]
        if not ip.startswith("219.100.37."):
            continue
        import csv
        import io

        fields = next(csv.reader(io.StringIO(line)))
        text = base64.b64decode(fields[14]).decode()
        proto = port = None
        for raw_line in text.splitlines():
            stripped = raw_line.split("#", 1)[0].strip()
            parts = stripped.split()
            if parts[:1] == ["proto"] and len(parts) > 1 and parts[1].startswith("tcp"):
                proto = "tcp"
            elif parts[:1] == ["remote"] and len(parts) >= 3 and parts[1] == ip:
                port = int(parts[2])
        if proto != "tcp" or not port:
            continue

        def block(tag):
            start = text.index(f"<{tag}>") + len(tag) + 2
            end = text.index(f"</{tag}>", start)
            return text[start:end].strip()

        return {
            "hostname": fields[0],
            "ip": ip,
            "port": port,
            "proto": "tcp",
            "cert": block("cert"),
            "key": block("key"),
        }
    raise SystemExit("no academic tcp relay in the saved list")


def exchange(payload, timeout):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect(SOCK)
    sock.sendall((json.dumps(payload) + "\n").encode())
    events = []
    buf = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if not line.strip():
                continue
            event = json.loads(line)
            events.append(event)
            print(event.get("state"), event.get("reason"), flush=True)
            if event.get("state") in {"connected", "failed", "disconnected"}:
                sock.close()
                return events
    sock.close()
    return events


def main():
    target = load_target()
    print(f"relay {target['hostname']} {target['ip']}:{target['port']}", flush=True)
    before = public_ip()
    print("before", before, flush=True)
    events = exchange(
        {
            "op": "connect",
            "ip": target["ip"],
            "port": target["port"],
            "proto": "tcp",
            "cert": target["cert"],
            "key": target["key"],
        },
        50,
    )
    last = events[-1] if events else {}
    if last.get("state") != "connected":
        raise SystemExit(f"first connect did not succeed: {last}")
    during = public_ip()
    print("during", during, "dns", nameservers(), flush=True)
    if during == before:
        raise SystemExit("public address did not change")
    # Second connect must not need an administrator prompt. It replaces the tunnel.
    events = exchange(
        {
            "op": "connect",
            "ip": target["ip"],
            "port": target["port"],
            "proto": "tcp",
            "cert": target["cert"],
            "key": target["key"],
        },
        50,
    )
    last = events[-1] if events else {}
    print("second", last.get("state"), last.get("reason"), flush=True)
    if last.get("state") != "connected":
        raise SystemExit(f"second connect did not succeed: {last}")
    end = exchange({"op": "disconnect"}, 20)
    print("disconnect", end[-1] if end else None, flush=True)
    time.sleep(1)
    after = public_ip()
    print("after", after, flush=True)
    if after != before:
        raise SystemExit("address was not restored")
    print("helper ok", flush=True)


if __name__ == "__main__":
    main()
