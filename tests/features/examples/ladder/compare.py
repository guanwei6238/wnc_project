"""Threshold ladder (NetBeacon): wnc-gw snapshots against a Python reference from the same pcap.

python3 -I compare.py <pcap> <records.jsonl> [--capture <gw capture pcap>] [--exclude-net 10.0.0.0/8]
  Reference: per flow (both directions, one key), cumulative state at its 2nd, 4th, 8th, ... packet:
  packets, sum / sum of squares / max / min of the IPv4 total length, the 8 size bins, min gap between
  packets; mean and population variance from them. ipd is compared with the pcap, or with --capture.
"""
import argparse
import collections
import ipaddress
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import pcapref  # noqa: E402

EDGES = [(48, 64), (80, 96), (96, 112), (112, 128), (128, 144), (144, 160), (160, 176), (176, 192)]
FIELDS = ('pkts', 'sum', 'sumsq', 'size_max', 'size_min', 'bins')


def reference(path, skip, max_frame=None):
    flows, out = {}, {}
    for ts, b in pcapref.frames(path):
        if max_frame and len(b) > max_frame:
            continue
        p = pcapref.parse(b)
        if p is None or not p['has_l4'] or skip(pcapref.ip(p['saddr']), pcapref.ip(p['daddr'])):
            continue
        key = pcapref.flow_key(p)
        size = p['total_len']
        s = flows.get(key)
        if s is None:
            flows[key] = s = {'pkts': 0, 'sum': 0, 'sumsq': 0, 'size_max': size, 'size_min': size, 'bins': [0] * 8,
                              'ipd_min_ns': None, 'last': ts}
        else:
            gap = ts - s['last']
            s['last'] = ts
            s['ipd_min_ns'] = gap if s['ipd_min_ns'] is None else min(s['ipd_min_ns'], gap)
        s['pkts'] += 1
        s['sum'] += size
        s['sumsq'] += size * size
        s['size_max'] = max(s['size_max'], size)
        s['size_min'] = min(s['size_min'], size)
        for i, (lo, hi) in enumerate(EDGES):
            if lo <= size < hi:
                s['bins'][i] += 1
        n = s['pkts']
        if n >= 2 and n & (n - 1) == 0:
            snap = {f: (list(s[f]) if f == 'bins' else s[f]) for f in FIELDS}
            snap['ipd_min_ns'] = s['ipd_min_ns']
            snap['mean'] = s['sum'] / n
            snap['var'] = s['sumsq'] / n - snap['mean'] ** 2
            out[(key, n)] = snap
    return out


def pct(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(q / 100 * len(values)))] if values else None


def compare_ipd(got, ref, label):
    pairs = [(got[k]['ipd_min_ns'], ref[k]['ipd_min_ns']) for k in got if k in ref]
    err = [abs(a - b) for a, b in pairs]
    rel = [abs(a - b) / b for a, b in pairs if b > 0]
    within = sum(1 for e in err if e <= 10_000)
    print(f'  ipd_min vs {label}: {len(pairs)} snapshots; |error| ns median {pct(err, 50)}, p90 {pct(err, 90)}, '
          f'p99 {pct(err, 99)}; relative median {pct(rel, 50):.3g}, p90 {pct(rel, 90):.3g}; '
          f'|error| <= 10 µs {within}/{len(err)} ({100 * within / max(1, len(err)):.2f}%)')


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
    ref = reference(args.pcap, skip, args.max_frame)
    got, dup = {}, 0
    for line in open(args.records):
        if not line.startswith('{'):
            continue
        r = json.loads(line)
        if skip(r['a_addr'], r['b_addr']):
            continue
        k = ((r['a_addr'], r['b_addr'], r['a_port'], r['b_port'], r['proto']), r['pkts'])
        dup += k in got
        got[k] = r
    same = sum(1 for k in got if k in ref and all(got[k][f] == ref[k][f] for f in FIELDS))
    bad = collections.Counter(f for k in got if k in ref for f in FIELDS if got[k][f] != ref[k][f])
    missing = [k for k in ref if k not in got]
    extra = [k for k in got if k not in ref]
    print(f'reference snapshots {len(ref)}, wnc-gw snapshots {len(got)} (duplicate keys {dup})')
    print(f'  same in {", ".join(FIELDS)}: {same}/{len(ref)} ({100 * same / max(1, len(ref)):.3f}%); '
          f'fields that differ {dict(bad)}; missing {len(missing)}, extra {len(extra)}')
    for what, ks in (('missing', missing), ('extra', extra)):
        if ks:
            print(f'    first {what}: {ks[0]}')
    for name, mine in (('size_mean', 'mean'), ('size_var', 'var')):
        ok = sum(1 for k in got if k in ref and got[k][name] is not None
                 and abs(got[k][name] - ref[k][mine]) <= 1e-6 * max(1.0, abs(ref[k][mine])))
        print(f'  derived {name} equal to Python (relative 1e-6): {ok}/{sum(1 for k in got if k in ref)}')
    print('  snapshots by packet count:', dict(sorted(collections.Counter(k[1] for k in got).items())))
    print(f'  largest drops field: {max((r["drops"] for r in got.values()), default=0)}')
    compare_ipd(got, ref, 'the pcap')
    if args.capture:
        cap = reference(args.capture, skip)
        same = sum(1 for k in got if k in cap and all(got[k][f] == cap[k][f] for f in FIELDS))
        print(f'  capture: {len(cap)} snapshots, same non-time fields as wnc-gw {same}/{len(cap)}')
        compare_ipd(got, cap, 'the capture')


if __name__ == '__main__':
    main()
