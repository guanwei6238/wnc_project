"""Cut a classic Ethernet pcap and write each packet's µs timestamp over its MAC addresses.

BPF_PROG_TEST_RUN does not pass pcap timestamps to the program, so flowend_tc_pcap reads bytes
0-7 (little-endian µs) and expects b"WNCT" at bytes 8-11.

usage: python3 -I stamp_pcap.py <in.pcap> <out.pcap> [--start S] [--end S] [--max N] [--max-len B] [--no-stamp]
  --start/--end: epoch seconds (keep packets with start <= ts < end); --max: stop after N packets
  --max-len: drop frames longer than B bytes (tcpreplay cannot send frames above the MTU)
  --no-stamp: only cut, keep the MAC addresses (for tcpreplay)
prints one JSON line: packets written, first and last timestamp (µs)
"""

import json
import struct
import sys

MAGIC = b"WNCT"


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    stamp = "--no-stamp" not in argv
    argv = [a for a in argv if a != "--no-stamp"]
    src, dst = argv[0], argv[1]
    opts = dict(zip(argv[2::2], argv[3::2]))
    start = float(opts.get("--start", "-inf"))
    end = float(opts.get("--end", "inf"))
    limit = int(opts.get("--max", "1000000"))
    max_len = int(opts.get("--max-len", "262144"))
    with open(src, "rb") as f, open(dst, "wb") as out:
        header = f.read(24)
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            sys.exit("error: not a classic pcap (convert with: editcap -F pcap in out)")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        if struct.unpack(endian + "I", header[20:24])[0] != 1:
            sys.exit("error: link type is not Ethernet")
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        record = struct.Struct(endian + "IIII")
        written = 0
        first = last = None
        while written < limit:
            raw = f.read(16)
            if len(raw) < 16:
                break
            sec, frac, caplen, wirelen = record.unpack(raw)
            ts = sec + (frac / 1e9 if nano else frac / 1e6)
            if ts < start:
                f.seek(caplen, 1)
                continue
            if ts >= end:
                break
            data = f.read(caplen)
            if caplen > max_len:
                continue
            us = sec * 1_000_000 + (frac // 1000 if nano else frac)
            if caplen < 12:
                continue
            if stamp:
                data = struct.pack("<Q", us) + MAGIC + data[12:]
            out.write(struct.pack("<IIII", sec, us % 1_000_000, caplen, wirelen) + data)
            written += 1
            first = us if first is None else first
            last = us
    print(json.dumps({"packets": written, "first_us": first, "last_us": last}))


if __name__ == "__main__":
    main(sys.argv[1:])
