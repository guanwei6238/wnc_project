"""Time window per source host (host aggregation): wnc-gw map reads against a Python reference.

python3 -I compare.py <pcap> <records.jsonl> [--exclude-net 10.0.0.0/8]
  test (one read, from `features test`): cumulative counts for the whole pcap.
  run (one read every interval): window k is (read k-1, read k] by the ts_ms of the reads; <pcap> must
  be a capture taken at the gateway during the run so its timestamps share the clock with ts_ms.
  The window's count is d_pkts / d_bytes; a key's first read has no previous value, so d_* is null
  and the count is pkts / bytes (the map starts at 0 and entries are never deleted).
Kinds: 0 host total, 1 dst address, 2 src port, 3 dst port, 4 IPv4 total length, 5 bit length of
the gap to the host's previous packet in µs. Entropy (log2) per host and kind from the counts.
"""
import argparse
import bisect
import collections
import ipaddress
import json
import math
import os
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import pcapref  # noqa: E402

KINDS = {0: 'total', 1: 'dst_ip', 2: 'src_port', 3: 'dst_port', 4: 'size', 5: 'gap'}


def ref_packets(path, skip, max_frame=None):
    last, out = {}, []
    for ts, b in pcapref.frames(path):
        if max_frame and len(b) > max_frame:
            continue
        p = pcapref.parse(b)
        if p is None:
            continue
        s = pcapref.ip(p['saddr'])
        if skip(s, pcapref.ip(p['daddr'])):
            continue
        prev = last.get(s)
        last[s] = ts
        vals = {0: 0, 1: struct.unpack('<I', p['daddr'])[0], 2: p['sport'], 3: p['dport'], 4: p['total_len']}
        if prev is not None:
            vals[5] = ((ts - prev) // 1000).bit_length()
        out.append((ts, s, p['total_len'], vals))
    return out


def tally(packets):
    c = collections.defaultdict(lambda: [0, 0])
    for _, s, size, vals in packets:
        for kind, v in vals.items():
            c[(s, kind, v)][0] += 1
            c[(s, kind, v)][1] += size
    return c


def entropy(counts, kind):
    by_host = collections.defaultdict(list)
    for (s, k, _), (n, _) in counts.items():
        if k == kind and n > 0:
            by_host[s].append(n)
    out = {}
    for s, ns in by_host.items():
        total = sum(ns)
        out[s] = -sum(n / total * math.log2(n / total) for n in ns)
    return out


def check(label, got, ref):
    keys = set(got) | set(ref)
    same = sum(1 for k in keys if got.get(k, [0, 0]) == ref.get(k, [0, 0]))
    by_kind = collections.Counter(k[1] for k in keys if got.get(k, [0, 0]) != ref.get(k, [0, 0]))
    print(f'  {label}: keys {len(keys)}, same pkts and bytes {same} ({100 * same / max(1, len(keys)):.3f}%); '
          f'differ by kind {dict(sorted(by_kind.items()))}')
    for kind in KINDS:
        if kind == 0:
            continue
        eg, er = entropy(got, kind), entropy(ref, kind)
        hosts = set(eg) | set(er)
        close = sum(1 for h in hosts if abs(eg.get(h, 0) - er.get(h, 0)) <= 1e-9)
        worst = max((abs(eg.get(h, 0) - er.get(h, 0)) for h in hosts), default=0)
        print(f'    entropy {KINDS[kind]:8} hosts {len(hosts)}, equal {close}, largest difference {worst:.4f} bits')
    return same, len(keys)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pcap')
    ap.add_argument('records')
    ap.add_argument('--exclude-net', action='append', default=[])
    ap.add_argument('--shift-ms', type=float, default=0, help='move every window end earlier by this much')
    ap.add_argument('--max-frame', type=int, help='skip frames longer than this (tcpreplay cannot send them)')
    args = ap.parse_args()
    nets = [ipaddress.ip_network(n) for n in args.exclude_net]
    skip = lambda s, d: any(ipaddress.ip_address(x) in n for n in nets for x in (s, d))  # noqa: E731
    reads = collections.defaultdict(list)
    for line in open(args.records):
        if line.startswith('{'):
            r = json.loads(line)
            reads[r['ts_ms']].append(r)
    times = sorted(reads)
    packets = ref_packets(args.pcap, skip, args.max_frame)
    failed = [r['pkts'] for t in times for r in reads[t] if r['kind'] == 255]
    print(f'reads {len(times)}, reference packets {len(packets)}, records {sum(len(v) for v in reads.values())}, '
          f'failed inserts in the last read {failed[-1] if failed else None}')

    def counts(rows, window):
        out, filled = {}, 0
        for r in rows:
            if r['kind'] == 255 or skip(r['saddr'], '0.0.0.0'):
                continue
            if window:
                if r['d_pkts'] is None:
                    filled += 1
                    n, b = r['pkts'], r['bytes']
                else:
                    n, b = r['d_pkts'], r['d_bytes']
                if n == 0:
                    continue
            else:
                n, b = r['pkts'], r['bytes']
            out[(r['saddr'], r['kind'], r['val'])] = [n, b]
        return out, filled

    if len(times) == 1:
        got, _ = counts(reads[times[0]], False)
        check('whole pcap', got, tally(packets))
        return
    stamps = [ts for ts, *_ in packets]
    total_same = total_keys = 0
    print(f'  {"window":>6} {"end (ms)":>14} {"pkts":>6} {"null d_*":>8}')
    for k in range(len(times)):
        end = lambda t: int((t - args.shift_ms) * 1_000_000)  # noqa: E731
        lo = bisect.bisect_right(stamps, end(times[k - 1])) if k else 0
        hi = bisect.bisect_right(stamps, end(times[k]))
        got, filled = counts(reads[times[k]], True)
        ref = tally(packets[lo:hi])
        if not ref and not got:
            continue
        print(f'  {k:6} {times[k]:14} {hi - lo:6} {filled:8}')
        same, n = check(f'window {k}', got, ref)
        total_same += same
        total_keys += n
    print(f'all windows: same {total_same}/{total_keys} ({100 * total_same / max(1, total_keys):.3f}%)')


if __name__ == '__main__':
    main()
