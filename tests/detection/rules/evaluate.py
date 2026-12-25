#!/usr/bin/env python3
"""Detection of labelled flows by one or more eve.json files, three ways per label:
  on_flow  flows an alert is on (same 5-tuple; the alert's time within the flow, 1 s of slack)
  covered  flows an alert speaks for: rules with a threshold report once per window, so the rule's wnc_cover (see wnc.rules)
           says which flows between alert time - W and + W it stands for; W is the rule's threshold seconds (60 without one).
           Rules without wnc_cover (ET): flow; with a threshold scan when they count by source, else pair.
  minutes  minutes (epoch) with flows of the label, and those of them with a covered flow
Benign flows are measured the same way, so covered / flows of Benign is the false positive rate.
Covered is also given for ET rules alone (et), wnc.rules alone (wnc), and both without the low-severity rules LOW (main).

Usage: python3 -I evaluate.py <conn.log.labeled> <out.json> --rules a.rules [b.rules...] --eve a.json [b.json...]
         [--sids list.txt] (only these SIDs; wnc.rules SIDs always count) [--ids2017 day] [--part dev|holdout|all] [--cic]
       python3 -I evaluate.py --merge out.json shard.json...   (shards: split -n r/N --filter='... /dev/stdin shard$FILE')
"""
import argparse
import bisect
import collections
import importlib.util
import json
import pathlib
import re
import sys
from datetime import datetime

HERE = pathlib.Path(__file__).resolve().parent
LOW = {1100032, 1100033}
WAYS = ('any', 'et', 'wnc', 'main')
PROTO = {'TCP': 'tcp', 'UDP': 'udp', 'ICMP': 'icmp', 'IPv6-ICMP': 'icmp'}


def read_rules(paths):
    rules = {}
    for p in paths:
        for line in open(p, errors='replace'):
            if not line.startswith('alert'):
                continue
            sid = int(re.search(r'[;( ]sid:\s*(\d+)', line)[1])
            sec = re.search(r'(?:threshold|detection_filter):[^;]*seconds (\d+)', line)
            cover = re.search(r'wnc_cover (\w+)', line)
            rules[sid] = (cover[1] if cover else 'flow' if not sec else 'scan' if 'track by_src' in line else 'pair', int(sec[1]) if sec else 60)
    return rules


def keys_of(kind, a):
    """What an alert covers, in terms of a flow's (orig, resp, proto, dport)."""
    s, d, p = a['src_ip'], a['dest_ip'], PROTO.get(a.get('proto'), 'other')
    if kind == 'pair':
        return ('pair', *sorted((s, d)))
    if kind == 'scan':
        return ('scan', s, p, a.get('dest_port', 0))
    if kind == 'source':
        return ('source', s)
    if kind == 'victim':
        return ('victim', d, p, a.get('dest_port', 0))
    if kind == 'host':
        return ('host', d, p)
    raise SystemExit(f'error: unknown wnc_cover {kind}')


def report(out, path, minutes=True):
    for name, r in sorted(out['labels'].items(), key=lambda kv: -kv[1]['flows']):
        n = r['flows']
        print(f"{name[:44]:44} {n:>10} on {r['on_flow'] / n:7.2%} " + ' '.join(f'{w} {r[w] / n:7.2%}' for w in WAYS)
              + f" min {len(r['minutes_main'])}/{len(r['minutes'])} {dict(list(r['sids'].items())[:4])}")
    json.dump(out, open(path, 'w'))


def merge(path, parts):
    out = None
    for p in parts:
        d = json.load(open(p))
        if out is None:
            out = d
            continue
        for name, r in d['labels'].items():
            o = out['labels'].setdefault(name, r)
            if o is r:
                continue
            for k in ('flows', 'on_flow', *WAYS):
                o[k] += r[k]
            for k in ('minutes', 'minutes_main'):
                o[k] = sorted(set(o[k]) | set(r[k]))
            o['sids'] = dict((collections.Counter(o['sids']) + collections.Counter(r['sids'])).most_common())
    report(out, path)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--merge':
        return merge(sys.argv[2], sys.argv[3:])
    ap = argparse.ArgumentParser()
    ap.add_argument('conn'); ap.add_argument('out')
    ap.add_argument('--rules', nargs='+', required=True); ap.add_argument('--eve', nargs='+', required=True)
    ap.add_argument('--sids'); ap.add_argument('--ids2017'); ap.add_argument('--part', default='dev', choices=['dev', 'holdout', 'all'])
    ap.add_argument('--cic', action='store_true')
    o = ap.parse_args()
    rules = read_rules(o.rules)
    keep = {int(x) for x in open(o.sids)} if o.sids else None

    cover = collections.defaultdict(list)      # key -> [(from, to, sid)]
    direct = collections.defaultdict(list)     # 5-tuple -> [(time, sid)]
    alerts = collections.Counter()
    for path in o.eve:
        for line in open(path):
            a = json.loads(line)
            if a.get('event_type') != 'alert' or 'src_ip' not in a:
                continue
            sid = a['alert']['signature_id']
            if keep is not None and sid not in keep and not 1100000 <= sid < 1200000:
                continue
            alerts[sid] += 1
            kind, sec = rules.get(sid, ('flow', 60))
            t = datetime.fromisoformat(a['timestamp']).timestamp()
            p = PROTO.get(a.get('proto'), 'other')
            if o.cic and p not in ('tcp', 'udp'):
                p = 'other'
            sp, dp = (0, 0) if p in ('icmp', 'other') else (a.get('src_port', 0), a.get('dest_port', 0))
            direct[(p, *sorted(((a['src_ip'], sp), (a['dest_ip'], dp))))].append((t, sid))
            if kind != 'flow':
                k = keys_of(kind, a)
                if o.cic and p == 'other':
                    k = tuple('other' if x == 'icmp' else x for x in k)
                L = cover[k]
                # the same rule again within its window: extend the last span instead of adding one
                if L and L[-1][2] == sid and t - sec <= L[-1][1] and t >= L[-1][0]:
                    L[-1] = (L[-1][0], max(L[-1][1], t + sec), sid)
                else:
                    L.append((t - sec, t + sec, sid))
    for L in direct.values():
        L.sort()

    cut = None
    if o.ids2017:
        spec = importlib.util.spec_from_file_location('ids2017', HERE / 'analysis/cicids2017.py')
        m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        sp, bend = m.split(o.ids2017), m.benign_end(o.ids2017)
        cut = lambda label, detail, ts: ts <= (bend if label.lower() == 'benign' else sp[m.family(label, detail)][2])

    lab = {}
    for line in open(o.conn, errors='replace'):
        if line[0] == '#' or not line.strip():
            continue
        x = line.split()
        if len(x) < 23:
            continue
        ts = float(x[0])
        if cut and o.part != 'all' and cut(x[-2], x[-1], ts) != (o.part == 'dev'):
            continue
        name = x[-2] if x[-1] == '-' else f'{x[-2]} {x[-1]}'
        r = lab.get(name)
        if r is None:
            r = lab[name] = {'flows': 0, 'on_flow': 0, 'm': set(), 'mc': set(), 'sids': collections.Counter()} | dict.fromkeys(WAYS, 0)
        r['flows'] += 1
        minute = int(ts // 60)
        r['m'].add(minute)
        orig, resp, p = x[2], x[4], x[6]
        dp = int(x[5]) if x[5].isdigit() else 0
        end = ts + (0.0 if x[8] == '-' else float(x[8])) + 1
        ports = (0, 0) if p in ('icmp', 'other') else (int(x[3]), dp)
        sids = set()
        D = direct.get((p, *sorted(((orig, ports[0]), (resp, ports[1])))))
        if D:
            i = bisect.bisect_left(D, (ts - 1, 0))
            while i < len(D) and D[i][0] <= end:
                sids.add(D[i][1]); i += 1
            if sids:
                r['on_flow'] += 1
        for k in (('pair', *sorted((orig, resp))), ('scan', orig, p, dp), ('source', orig), ('victim', resp, p, dp), ('host', resp, p)):
            for a, b, s in cover.get(k, ()):
                if a <= ts <= b:
                    sids.add(s)
        if sids:
            ours = [1100000 <= s < 1200000 for s in sids]
            r['any'] += 1; r['et'] += not all(ours); r['wnc'] += any(ours); r['sids'].update(sids)
            if sids - LOW:
                r['main'] += 1; r['mc'].add(minute)

    out = {'conn': o.conn, 'part': o.part, 'alerts': dict(alerts.most_common()), 'labels': {}}
    for name, r in lab.items():
        out['labels'][name] = {k: r[k] for k in ('flows', 'on_flow', *WAYS)} | {
            'minutes': sorted(r['m']), 'minutes_main': sorted(r['mc']), 'sids': dict(r['sids'].most_common())}
    report(out, o.out)


if __name__ == '__main__':
    main()
