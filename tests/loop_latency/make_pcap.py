#!/usr/bin/env python3
"""make_pcap.py — the traffic for the loop latency measurement.

  udp.pcap     1,000 UDP frames of 214 bytes, 192.168.10.2:40000-40049 -> 10.99.2.2:9 (50 connections)
  canary.pcap  20 frames whose payload holds WNC-ALERT-CANARY (not used in the 2026-12-07 runs)
The destination MAC is one nobody has, so the Pi's bridge floods the frames out of its other port.
Usage: python3 make_pcap.py <directory>
"""
import struct
import sys


def mac(text):
    return bytes(int(x, 16) for x in text.split(":"))


def frame(sport, payload):
    udp = struct.pack("!HHHH", sport, 9, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes([192, 168, 10, 2]), bytes([10, 99, 2, 2]))
    s = sum(struct.unpack("!10H", ip))
    s = (s & 0xFFFF) + (s >> 16)
    s = ~(s + (s >> 16)) & 0xFFFF
    ip = ip[:10] + struct.pack("!H", s) + ip[12:]
    return mac("02:00:00:00:00:02") + mac("02:00:00:00:00:01") + b"\x08\x00" + ip + udp


def write(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, p in enumerate(frames):
            f.write(struct.pack("<IIII", 0, i, len(p), len(p)) + p)


if __name__ == "__main__":
    out = sys.argv[1]
    write(f"{out}/udp.pcap", [frame(40000 + i % 50, b"x" * 172) for i in range(1000)])
    write(f"{out}/canary.pcap", [frame(41000, (b"WNC-ALERT-CANARY " * 11)[:172]) for i in range(20)])
