#!/usr/bin/env python3
"""Replay the pcaps of live_slices.py through a gateway: frames from the inside MAC go out of <lan>, the rest out of <wan>, with the recorded timing.
When a TCP connection changes direction the frame waits TURN seconds: two NICs batch on their own, and an answer that
overtakes what it answers (never seen with real hosts) makes Suricata lose the connection's HTTP and SSH.

Usage: python3 -I live_replay.py <lan if> <wan if> <speed> <max pps> <pcap>...      prints one line per pcap; needs CAP_NET_RAW
"""
import socket
import struct
import sys
import time

if sys.argv[1] == '--inside':         # print the inside addresses of a pcap
    d = open(sys.argv[2], 'rb').read(); i = 24; seen = set()
    while i < len(d):
        c = struct.unpack_from('<I', d, i + 8)[0]; f = d[i + 16:i + 16 + c]; i += 16 + c
        if f[6:12] == b'\x02\0\0\0\0\x01':
            seen.add(f[26:30])
    print(*(socket.inet_ntoa(x) + '/32' for x in seen), sep='\n')
    sys.exit()
lan, wan, speed, pps, *files = sys.argv[1:]
socks = []
for name in (lan, wan):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((name, 0)); socks.append(s)
gap = 1 / float(pps); TURN = 0.004
for path in files:
    data = open(path, 'rb').read(); i = 24; start = due = time.monotonic(); n = 0; first = None; turn = {}
    while i < len(data):
        s, u, c, _ = struct.unpack_from('<IIII', data, i); frame = data[i + 16:i + 16 + c]; i += 16 + c; t = s + u / 1e6
        first = t if first is None else first
        side = frame[6:12] != b'\x02\0\0\0\0\x01'; key = None
        if frame[23] == 6:
            o = 14 + (frame[14] & 15) * 4; a, b = frame[26:30] + frame[o:o + 2], frame[30:34] + frame[o + 2:o + 4]; key = (min(a, b), max(a, b))
        due = max(due + gap, start + (t - first) / float(speed))
        if key in turn and turn[key][0] != side:
            due = max(due, turn[key][1] + TURN)
        w = due - time.monotonic()
        if w > 0:
            time.sleep(w)
        elif w < -0.1:
            due = time.monotonic()
        socks[side].send(frame); n += 1
        if key:
            turn[key] = side, time.monotonic()
    print(path.rsplit('/', 1)[-1], n, f'{time.monotonic() - start:.1f}s', flush=True)
    time.sleep(0.5)
