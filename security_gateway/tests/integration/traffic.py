#!/usr/bin/env python3
"""Echo traffic with counts, for the integration tests.

  traffic.py serve PROTO PORT REPORT     echo server; on SIGTERM writes REPORT (JSON):
                                         per client "ip:port" the messages and bytes received and
                                         the sha256 of what was received, plus every canary seen
  traffic.py send PROTO HOST PORT SPORT COUNT INTERVAL [CANARY_AT CANARY]
                                         sends COUNT messages of 200 bytes (message i is CANARY at
                                         index CANARY_AT), reads the echoes, prints JSON: sent,
                                         echoed, sha256 of what was sent
"""
import hashlib
import json
import select
import signal
import socket
import sys
import time

SIZE = 200


def message(i, canary_at, canary):
    if i == canary_at:
        body = canary.encode()
    else:
        body = f"wnc-it message {i:06d} ".encode()
    return (body * (SIZE // len(body) + 1))[:SIZE]


def serve(proto, port, report):
    seen = {}

    def note(peer, data):
        entry = seen.setdefault(peer, {"messages": 0, "bytes": 0, "sha": hashlib.sha256(), "canaries": []})
        entry["bytes"] += len(data)
        entry["sha"].update(data)
        for canary in (b"WNC-ALERT-CANARY", b"WNC-DROP-CANARY"):
            if canary in data:
                entry["canaries"].append(canary.decode())
        return entry

    def write(*_):
        out = {p: {"messages": e["messages"], "bytes": e["bytes"], "sha256": e["sha"].hexdigest(), "canaries": e["canaries"]} for p, e in seen.items()}
        with open(report, "w") as f:
            json.dump(out, f)
        sys.exit(0)

    signal.signal(signal.SIGTERM, write)
    if proto == "udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", port))
        while True:
            data, addr = s.recvfrom(65535)
            note(f"{addr[0]}:{addr[1]}", data)["messages"] += 1
            try:
                s.sendto(data, addr)
            except OSError:
                pass
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", port))
    listener.listen(16)
    conns = {}
    while True:
        ready, _, _ = select.select([listener, *conns], [], [])
        for r in ready:
            if r is listener:
                c, addr = listener.accept()
                conns[c] = f"{addr[0]}:{addr[1]}"
                continue
            data = r.recv(65535)
            if not data:
                r.close()
                del conns[r]
                continue
            entry = note(conns[r], data)
            entry["messages"] = entry["bytes"] // SIZE
            try:
                r.sendall(data)
            except OSError:
                pass


def send(proto, host, port, sport, count, interval, canary_at=-1, canary=""):
    kind = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
    s = socket.socket(socket.AF_INET, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", sport))
    s.connect((host, port))
    s.settimeout(0.2)
    sha = hashlib.sha256()
    echoed = 0
    for i in range(count):
        data = message(i, canary_at, canary)
        sha.update(data)
        s.send(data)
        try:
            echoed += len(s.recv(65535))
        except (socket.timeout, ConnectionRefusedError):
            pass
        time.sleep(interval)
    deadline = time.time() + 1
    while echoed < count * SIZE and time.time() < deadline:
        try:
            got = s.recv(65535)
        except (socket.timeout, ConnectionRefusedError):
            break
        if not got:
            break
        echoed += len(got)
    s.close()
    print(json.dumps({"sent": count, "bytes": count * SIZE, "echoed_bytes": echoed, "sha256": sha.hexdigest()}))


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    else:
        a = sys.argv[2:]
        extra = (int(a[6]), a[7]) if len(a) > 6 else ()
        send(a[0], a[1], int(a[2]), int(a[3]), int(a[4]), float(a[5]), *extra)
