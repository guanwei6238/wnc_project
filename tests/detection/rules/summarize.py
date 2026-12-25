#!/usr/bin/env python3
"""Tables from evaluate.py's JSON files: one row per label, and the totals the acceptance target asks for.

Usage: python3 -I summarize.py <out.tsv> <name=file.json>...
Prints per name the mean over the attack labels (each label counts once), the share of attack labels at 90% or more, and the benign flows.
Columns: dataset, label, flows, on_flow, any, et, wnc, main (percent of flows), minutes with a main alert, minutes, top sids.
"""
import json
import sys

out = open(sys.argv[1], 'w')
tot = {}
print('dataset', 'label', 'flows', 'on_flow', 'any', 'et', 'wnc', 'main', 'min_main', 'min', 'top_sids', sep='\t', file=out)
for arg in sys.argv[2:]:
    name, path = arg.split('=', 1)
    for label, r in sorted(json.load(open(path))['labels'].items(), key=lambda kv: -kv[1]['flows']):
        n = r['flows']
        print(name, label, n, *(f'{100 * r[k] / n:.2f}' for k in ('on_flow', 'any', 'et', 'wnc', 'main')), len(r['minutes_main']), len(r['minutes']),
              ' '.join(f'{s}:{c}' for s, c in list(r['sids'].items())[:5]), sep='\t', file=out)
        d = tot.setdefault(name.split('.')[0] if '.' in name else name, {'ben': [0, 0, 0, 0], 'att': {}})
        if label.lower().startswith('benign'):
            d['ben'] = [a + b for a, b in zip(d['ben'], (n, r['on_flow'], r['main'], r['et']))]
        else:
            a = d['att'].setdefault(label, [0, 0, 0, 0]); d['att'][label] = [x + y for x, y in zip(a, (n, r['main'], r['et'], r['any']))]
for name, d in tot.items():
    m = [100 * a[1] / a[0] for a in d['att'].values()]; e = [100 * a[2] / a[0] for a in d['att'].values()]; b = d['ben']
    att = f'{len(m)} attack labels: main {sum(m) / len(m):.1f}% (ET alone {sum(e) / len(e):.1f}%), {sum(x >= 90 for x in m)} labels >= 90%; ' if m else ''
    print(name, att + (f'benign {b[0]}: on {100 * b[1] / b[0]:.2f}%, main {100 * b[2] / b[0]:.2f}%, ET {100 * b[3] / b[0]:.2f}%' if b[0] else ''))
