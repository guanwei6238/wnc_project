"""Compare the window example's records with the official CICIoT2023 CSV, window by window and column by column.

  python3 -I compare.py OUT CSV_DIR [case...]
OUT/<case>/piece*.ring.jsonl (full windows) and piece*.partial.jsonl (the unfinished last window) come from
run_docker.sh; CSV_DIR/<case>.pcap.csv is the official per-pcap CSV. pcap2csv writes the pieces' CSVs in
os.listdir order, so each piece is a block of consecutive rows somewhere in the CSV: the block is found by matching
the piece's first windows.
"""
import csv
import json
import math
import os
import sys

FLAGS = 'fin syn rst psh ack ece cwr'.split()
RATIOS = [('HTTP', 'http'), ('HTTPS', 'https'), ('DNS', 'dns'), ('Telnet', 'telnet'), ('SMTP', 'smtp'), ('SSH', 'ssh'),
          ('IRC', 'irc'), ('TCP', 'tcp'), ('UDP', 'udp'), ('DHCP', 'dhcp'), ('ARP', 'arp'), ('ICMP', 'icmp'),
          ('IGMP', 'igmp'), ('IPv', 'ipv'), ('LLC', 'ipv')]
INT_COLUMNS = {'Protocol Type', 'ack_count', 'syn_count', 'fin_count', 'rst_count', 'Tot sum', 'Min', 'Max', 'Number'}
TIME_COLUMNS = {'Rate', 'IAT'}


def ours_to_csv(r):
    """One record in the CSV's columns. Std and Variance: the definition gives population values, pandas uses n-1."""
    n = r['packets']
    sample = n / (n - 1) if n > 1 else math.nan
    row = {
        'Header_Length': r['header_length'], 'Protocol Type': r['proto_mode'], 'Time_To_Live': r['time_to_live'],
        'Rate': math.inf if r['rate'] is None else r['rate'],
    }
    for f in FLAGS:
        row[f + '_flag_number'] = r[f + '_flag_number']
    for f in ['ack', 'syn', 'fin', 'rst']:
        row[f + '_count'] = r[f]
    for col, f in RATIOS:
        row[col] = r[f + '_ratio']
    row.update({
        'Tot sum': r['len_sum'], 'Min': r['min_len'], 'Max': r['max_len'], 'AVG': r['avg'],
        'Std': math.sqrt(r['var_pop'] * sample) if n > 1 else math.nan, 'Tot size': r['avg'], 'IAT': r['iat'],
        'Number': n, 'Variance': r['var_pop'] * sample if n > 1 else math.nan,
    })
    return row


def num(text):
    if text == '':
        return math.nan
    return float(text)


def load_pieces(case_dir):
    pieces = sorted({f.split('.')[0] for f in os.listdir(case_dir) if f.endswith('.ring.jsonl')},
                    key=lambda p: int(p[5:] or 0))
    out = []
    for p in pieces:
        rows = [json.loads(l) for l in open(os.path.join(case_dir, p + '.ring.jsonl')) if l.startswith('{')]
        rows += [r for r in (json.loads(l) for l in open(os.path.join(case_dir, p + '.partial.jsonl')) if l.startswith('{'))
                 if r['packets'] > 0]
        out.append((p, [ours_to_csv(r) for r in rows], rows))
    return out


def same_window(a, b):
    return all(a[k] == b[k] for k in ('Tot sum', 'Min', 'Max', 'Number'))


def find_block(csv_rows, ours, used):
    probe = min(5, len(ours))
    for start in range(len(csv_rows) - len(ours) + 1):
        if start in used:
            continue
        if all(same_window(csv_rows[start + i], ours[i]) for i in range(probe)):
            return start
    return None


def close(a, b, rel):
    if math.isnan(a) and math.isnan(b):
        return True
    if math.isinf(a) or math.isinf(b):
        return a == b
    return abs(a - b) <= rel * max(abs(a), abs(b)) or abs(a - b) <= 1e-12


def main(out_dir, csv_dir, cases):
    total = {}
    for case in cases:
        rows = list(csv.DictReader(open(os.path.join(csv_dir, case + '.pcap.csv'))))
        columns = [c for c in rows[0].keys() if c != 'Label']
        csv_rows = [{c: num(r[c]) for c in columns} for r in rows]
        pieces = load_pieces(os.path.join(out_dir, case))
        used, pairs, notes = set(), [], []
        for name, ours, raw in pieces:
            start = find_block(csv_rows, ours, used)
            if start is None:
                notes.append('%s: no block in the CSV matches the first windows' % name)
                continue
            used.add(start)
            pairs += [(ours[i], csv_rows[start + i], raw[i], name, i) for i in range(len(ours))]
            notes.append('%s: %d windows = CSV rows %d-%d' % (name, len(ours), start + 2, start + len(ours) + 1))
        print('## %s (%d CSV rows, %d windows compared)' % (case, len(csv_rows), len(pairs)))
        for n in notes:
            print('- ' + n)
        print()
        print('| column | equal | rel ≤ 1e-9 | rel ≤ 1e-6 | rel ≤ 1e-3 | max rel error |')
        print('|---|---|---|---|---|---|')
        for c in columns:
            stats = [0, 0, 0, 0]
            worst = 0.0
            for o, x, _, _, _ in pairs:
                a, b = float(o[c]), x[c]
                stats[0] += a == b or (math.isnan(a) and math.isnan(b))
                for k, rel in enumerate((1e-9, 1e-6, 1e-3), 1):
                    stats[k] += close(a, b, rel)
                if not (math.isnan(a) or math.isnan(b) or math.isinf(a) or math.isinf(b)) and max(abs(a), abs(b)) > 0:
                    worst = max(worst, abs(a - b) / max(abs(a), abs(b)))
                elif not close(a, b, 0):
                    worst = math.inf
            t = total.setdefault(c, [0, 0, 0, 0, 0])
            for k in range(4):
                t[k] += stats[k]
            t[4] += len(pairs)
            n = len(pairs) or 1
            print('| %s | %s |' % (c, ' | '.join(['%.2f%%' % (100 * s / n) for s in stats] + ['%.2e' % worst])))
        # Rate and IAT: pcap2csv works on float64 epoch seconds (ulp 2.4e-7 s around 2023), we on integer ns.
        # Undo the division to get the time each side used and compare it with that rounding.
        dspan = [abs(raw['span_ns'] * 1e-9 - o['Number'] / x['Rate']) for o, x, raw, _, _ in pairs
                 if x['Rate'] not in (0, math.inf) and not math.isnan(x['Rate'])]
        diat = [abs(o['IAT'] - x['IAT']) * o['Number'] for o, x, _, _, _ in pairs]
        print()
        print('time behind Rate (N / Rate) differs by at most %.3g s; IAT x N (sum of gaps) by at most %.3g s'
              % (max(dspan, default=0), max(diat, default=0)))
        bad = [(c, o, x, raw, name, i) for o, x, raw, name, i in pairs for c in columns
               if not close(float(o[c]), x[c], 1e-6)]
        if bad:
            print()
            print('first differences (rel > 1e-6):')
            for c, o, x, raw, name, i in bad[:8]:
                print('- %s window %d, %s: ours %r, CSV %r (other_conflict=%d)' % (name, i, c, o[c], x[c], raw['other_conflict']))
        print()
    print('## all cases')
    print()
    print('| column | equal | rel ≤ 1e-9 | rel ≤ 1e-6 | rel ≤ 1e-3 | windows |')
    print('|---|---|---|---|---|---|')
    for c, t in total.items():
        print('| %s | %s | %d |' % (c, ' | '.join('%.2f%%' % (100 * s / t[4]) for s in t[:4]), t[4]))


if __name__ == '__main__':
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    cases = sys.argv[3:] or sorted(os.listdir(sys.argv[1]))
    main(sys.argv[1], sys.argv[2], cases)
