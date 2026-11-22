"""Per-packet (Whisper) fields: wnc-gw records against a Python reference from a pcap.

python3 -I compare.py <pcap> <records.jsonl> [--capture <gw capture pcap>] [--exclude-net 10.0.0.0/8]
  The reference is every IPv4 packet of <pcap>, in order. Records are sorted by seq.
  --capture: also compare ipd with the gaps between the same packets in a capture taken at the
  gateway during `run` (timestamps there are close to where the program runs).
"""
import argparse
import collections
import ipaddress
import json
import os
import statistics
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import pcapref  # noqa: E402

FIELDS = ('saddr', 'total_len', 'proto', 'tcp_flags', 'proto_code', 'first')


def proto_code(proto, flags):
    if proto == 6:
        if flags & 0x02:
            return 1
        if flags & 0x01:
            return 40
        if flags & 0x04:
            return 1
        return 1000
    return 3 if proto == 17 else 10


def reference(path, skip, max_frame=None):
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
        out.append({'saddr': s, 'total_len': p['total_len'], 'proto': p['proto'], 'tcp_flags': p['tcp_flags'],
                    'proto_code': proto_code(p['proto'], p['tcp_flags']), 'first': prev is None,
                    'ipd_ns': None if prev is None else ts - prev})
    return out


def pct(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(q / 100 * len(values)))] if values else None


def describe(errs):
    a = [abs(e) for e in errs]
    return {'n': len(a), 'median': pct(a, 50), 'p90': pct(a, 90), 'p99': pct(a, 99), 'max': max(a) if a else None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pcap')
    ap.add_argument('records')
    ap.add_argument('--capture')
    ap.add_argument('--exclude-net', action='append', default=[])
    ap.add_argument('--max-frame', type=int, help='skip frames longer than this (tcpreplay cannot send them)')
    args = ap.parse_args()
    nets = [ipaddress.ip_network(n) for n in args.exclude_net]
    skip = lambda s, d: any(ipaddress.ip_address(x) in n for n in nets for x in (s, d))  # noqa: E731

    rows = [json.loads(line) for line in open(args.records) if line.startswith('{')]
    rows = [r for r in rows if not nets or not any(ipaddress.ip_address(r['saddr']) in n for n in nets)]
    rows.sort(key=lambda r: r['seq'])
    for r in rows:
        r['first'] = r['ipd_ns'] == 0
    ref = reference(args.pcap, skip, args.max_frame)
    seqs = [r['seq'] for r in rows]
    gaps = sum(1 for a, b in zip(seqs, seqs[1:]) if b != a + 1)
    print(f'records {len(rows)}, reference packets {len(ref)}, seq gaps {gaps}, '
          f'drops in the last record {rows[-1]["drops"] if rows else None}')
    if not nets and not args.capture:
        # Every IPv4 packet takes a seq, so a record lines up with the reference by seq even when
        # the ring buffer dropped some.
        ref = [ref[r['seq']] for r in rows]
    n = min(len(rows), len(ref))
    bad = collections.Counter()
    first_bad = None
    for i in range(n):
        for f in FIELDS:
            if rows[i][f] != ref[i][f]:
                bad[f] += 1
                if first_bad is None:
                    first_bad = (i, f, rows[i][f], ref[i][f])
    for f in FIELDS:
        print(f'  {f:11} match {n - bad[f]}/{n} ({100 * (n - bad[f]) / n:.3f}%)' if n else f'  {f}: no rows')
    if first_bad:
        print('  first mismatch (index, field, wnc-gw, reference):', first_bad)
    tstamp = collections.Counter('zero' if r['skb_tstamp'] == 0 else 'set' for r in rows)
    print('  skb->tstamp in the records:', dict(tstamp))

    pairs = [(rows[i]['ipd_ns'], ref[i]['ipd_ns']) for i in range(n) if ref[i]['ipd_ns'] is not None and not rows[i]['first']]
    if pairs:
        err = [a - b for a, b in pairs]
        rel = [abs(a - b) / b for a, b in pairs if b > 0]
        print(f'  ipd vs the pcap: {len(pairs)} gaps; |error| ns {describe(err)}; '
              f'relative error median {pct(rel, 50):.3g}, p90 {pct(rel, 90):.3g}')
        print(f'    wnc-gw ipd median {statistics.median(a for a, _ in pairs)} ns, pcap ipd median {statistics.median(b for _, b in pairs)} ns')
    if args.capture:
        cap = reference(args.capture, skip)
        m = min(len(cap), n)
        same = sum(1 for i in range(m) if all(cap[i][f] == rows[i][f] for f in FIELDS))
        print(f'  capture: {len(cap)} packets, same fields as the records at the same position: {same}/{m}')
        pairs = [(rows[i]['ipd_ns'], cap[i]['ipd_ns']) for i in range(m) if cap[i]['ipd_ns'] is not None and not rows[i]['first']]
        err = [a - b for a, b in pairs]
        rel = [abs(a - b) / b for a, b in pairs if b > 0]
        print(f'  ipd vs the capture: {len(pairs)} gaps; |error| ns {describe(err)}; relative error median {pct(rel, 50):.3g}, '
              f'p90 {pct(rel, 90):.3g}, p99 {pct(rel, 99):.3g}')
        within = sum(1 for e in err if abs(e) <= 10_000)
        print(f'    |error| <= 10 µs: {within}/{len(err)} ({100 * within / max(1, len(err)):.2f}%)')


if __name__ == '__main__':
    main()
