"""Writes a pcap of one UDP flow, every packet 100 bytes of IPv4 (for the multi-CPU race run).

python3 -I make_race_pcap.py <out.pcap> [packets]
  192.0.2.1:1000 -> 198.51.100.1:2000, 1 µs apart. With every packet the same size, a ladder snapshot at
  packet n is consistent only if sum = 100 n, sumsq = 10000 n and bin [96,112) = n.
"""
import struct
import sys


def main():
    out, count = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 200_000
    payload = b'r' * (100 - 28)
    udp = struct.pack('!HHHH', 1000, 2000, 8 + len(payload), 0) + payload
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes([192, 0, 2, 1]), bytes([198, 51, 100, 1]))
    s = sum(struct.unpack('!10H', ip))
    s = (s & 0xffff) + (s >> 16)
    ip = ip[:10] + struct.pack('!H', ~s & 0xffff) + ip[12:]
    frame = b'\x02\x00\x00\x00\x01\x01' + b'\x02\x00\x00\x00\x09\x09' + b'\x08\x00' + ip + udp
    with open(out, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range(count):
            f.write(struct.pack('<IIII', i // 1_000_000, i % 1_000_000, len(frame), len(frame)) + frame)


if __name__ == '__main__':
    main()
