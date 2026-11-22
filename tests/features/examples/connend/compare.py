"""Compare the connend example's records with IoT-23's Zeek conn.log.labeled, connection by connection.

  python3 -I compare.py OUT IOT23_DIR [scenario...]
OUT/<scenario>.<V>.{ring,map}.jsonl come from run_docker.sh (V = Zeek version profile 25, 26, 30). The detailed
tables use the profile that matches the date in the conn.log's #open line (cut-offs 2018-11-27 for Bro 2.6 and
2019-09-23 for Zeek 3.0, approximate release dates); a first table shows the history match of every profile. The final records are the ring buffer's reason-2 records
(ended by a timer or reuse) plus the map (still open at the end of the pcap); reason-1 records (snapshot when a TCP
close completes) are compared separately as the "eager" variant. A record matches a conn.log row on
(orig_h, orig_p, resp_h, resp_p, proto, ts in us); if only the swapped 5-tuple matches, the originator is wrong.
"""
import collections
import json
import os
import sys

FIELDS = ['duration', 'orig_bytes', 'resp_bytes', 'conn_state', 'history', 'orig_pkts', 'orig_ip_bytes', 'resp_pkts',
          'resp_ip_bytes']


def usec(text):
    sec, _, frac = text.partition('.')
    return int(sec) * 1_000_000 + int((frac + '000000')[:6])


def read_conn_log(path):
    names, rows, dup = None, [], 0
    seen = set()
    for line in open(path):
        line = line.rstrip('\n')
        if line.startswith('#fields'):
            names = line.split('\t')[1:-1] + line.split('\t')[-1].split()
            continue
        if line.startswith('#') or not line:
            continue
        head = line.split('\t')
        values = head[:-1] + head[-1].split()
        r = dict(zip(names, values))
        if r['uid'] in seen:
            dup += 1
            continue
        seen.add(r['uid'])
        rows.append(r)
    return rows, dup


def history(r):
    h = r['hist_lo'] | (r['hist_hi'] << 64)
    return bytes((h >> (8 * i)) & 0xff for i in range(r['hist_len'])).decode()


def ours_fields(r):
    dur_us = r['duration_ns'] // 1000
    has_dur = dur_us > 0
    proto = r['proto_name']
    hist = history(r) if proto in ('tcp', 'udp') else ''
    return {
        'duration': dur_us if has_dur else None,
        'orig_bytes': r['o_size'] if has_dur else None,
        'resp_bytes': r['r_size'] if has_dur else None,
        'conn_state': r['conn_state_name'],
        'history': hist or None,
        'orig_pkts': r['o_pkts'], 'orig_ip_bytes': r['o_ip_bytes'], 'resp_pkts': r['r_pkts'], 'resp_ip_bytes': r['r_ip_bytes'],
        'naive_orig_bytes': r['o_payload'] if has_dur else None, 'naive_resp_bytes': r['r_payload'] if has_dur else None,
        'hist_full': bool(r['flags'] & 2),
    }


def zeek_fields(z):
    opt = lambda v: None if v == '-' else int(v)
    return {
        'duration': None if z['duration'] == '-' else usec(z['duration']),
        'orig_bytes': opt(z['orig_bytes']), 'resp_bytes': opt(z['resp_bytes']),
        'conn_state': z['conn_state'], 'history': None if z['history'] == '-' else z['history'],
        'orig_pkts': int(z['orig_pkts']), 'orig_ip_bytes': int(z['orig_ip_bytes']),
        'resp_pkts': int(z['resp_pkts']), 'resp_ip_bytes': int(z['resp_ip_bytes']),
    }


def key(orig_h, orig_p, resp_h, resp_p, proto, ts):
    return (orig_h, int(orig_p), resp_h, int(resp_p), proto, ts)


def load(path):
    return [json.loads(l) for l in open(path) if l.startswith('{')]


def profile_of(log):
    opened = next(l.split('\t')[1].strip() for l in open(log) if l.startswith('#open'))
    return 25 if opened < '2018-11-27' else 26 if opened < '2019-09-23' else 30


def compare(out_dir, iot_dir, scenario, total, examples, profile=None):
    name = scenario.replace('/', '_')
    log = os.path.join(iot_dir, scenario, 'bro', 'conn.log.labeled')
    zeek, dup = read_conn_log(log)
    v = profile or profile_of(log)
    ring = load(os.path.join(out_dir, '%s.%d.ring.jsonl' % (name, v)))
    final = [r for r in ring if r['reason'] == 2] + load(os.path.join(out_dir, '%s.%d.map.jsonl' % (name, v)))
    eager = [r for r in ring if r['reason'] == 1]
    index = collections.defaultdict(list)
    for r in final:
        index[key(r['orig_h'], r['orig_p'], r['resp_h'], r['resp_p'], r['proto_name'], r['first_ns'] // 1000)].append(r)
    eager_index = {key(r['orig_h'], r['orig_p'], r['resp_h'], r['resp_p'], r['proto_name'], r['first_ns'] // 1000): r
                   for r in eager}
    s = total.setdefault('stats', collections.Counter())
    s['zeek rows'] += len(zeek)
    s['zeek duplicate rows dropped'] += dup
    s['our final records'] += len(final)
    used = set()
    for z in zeek:
        k = key(z['id.orig_h'], z['id.orig_p'], z['id.resp_h'], z['id.resp_p'], z['proto'], usec(z['ts']))
        swapped = key(z['id.resp_h'], z['id.resp_p'], z['id.orig_h'], z['id.orig_p'], z['proto'], usec(z['ts']))
        cand = [r for r in index.get(k, []) if id(r) not in used]
        orient = 'same'
        if not cand:
            cand = [r for r in index.get(swapped, []) if id(r) not in used]
            orient = 'swapped'
        if not cand:
            s['zeek rows without a record (%s, %s)' % (z['proto'], 'IPv6' if ':' in z['id.orig_h'] else 'IPv4')] += 1
            if len(examples['unmatched']) < 12:
                examples['unmatched'].append((scenario, z['ts'], z['id.orig_h'], z['id.orig_p'], z['id.resp_h'],
                                              z['id.resp_p'], z['proto'], z['conn_state'], z['history'], z['orig_pkts']))
            continue
        r = cand[0]
        used.add(id(r))
        waits = total.setdefault('wait', collections.defaultdict(list))
        waits[(z['proto'], z['conn_state'])].append(None if r['deadline_ns'] == 0 else (r['deadline_ns'] - r['pkt_ns']) / 1e9)
        src = total.setdefault('source', collections.Counter())
        src['ring buffer (ended when a later packet came)' if r.get('reason') == 2 else 'map at the end of the pcap'] += 1
        s['matched (%s originator)' % orient] += 1
        o, zf = ours_fields(r), zeek_fields(z)
        if orient == 'swapped':
            o = dict(o, orig_bytes=o['resp_bytes'], resp_bytes=o['orig_bytes'], orig_pkts=o['resp_pkts'],
                     resp_pkts=o['orig_pkts'], orig_ip_bytes=o['resp_ip_bytes'], resp_ip_bytes=o['orig_ip_bytes'],
                     naive_orig_bytes=o['naive_resp_bytes'], naive_resp_bytes=o['naive_orig_bytes'])
        proto = z['proto']
        for f in FIELDS:
            a, b = o[f], zf[f]
            if f == 'history' and o['hist_full'] and a and b and b.startswith(a):
                a = b
            ok = a == b
            c = total.setdefault((proto, f), collections.Counter())
            c['n'] += 1
            c['ok'] += ok
            if not ok:
                h = z['history']
                why = ('C/G in zeek history (bad checksum or content gap)' if any(x in h for x in 'CcGg')
                       else '^ in zeek history (roles flipped)' if '^' in h else 'other')
                total.setdefault('why', collections.Counter())[(proto, f, why)] += 1
            if not ok and len(examples[(proto, f)]) < 6:
                examples[(proto, f)].append((scenario, z['ts'], z['id.orig_h'], z['id.orig_p'], z['id.resp_h'],
                                             z['id.resp_p'], 'ours=%r zeek=%r' % (a, b), z['history'], orient))
        for f in ['orig_bytes', 'resp_bytes']:
            c = total.setdefault((proto, 'naive ' + f), collections.Counter())
            c['n'] += 1
            c['ok'] += o['naive_' + f] == zf[f]
        e = eager_index.get(k) or eager_index.get(swapped)
        if e is not None and proto == 'tcp':
            eo = ours_fields(e)
            for f in ['orig_pkts', 'resp_pkts', 'duration', 'history', 'conn_state']:
                c = total.setdefault(('tcp', 'eager ' + f), collections.Counter())
                c['n'] += 1
                c['ok'] += eo[f] == o[f]
    s['our records without a zeek row'] += sum(1 for rs in index.values() for r in rs if id(r) not in used)


def main(out_dir, iot_dir, scenarios):
    print('TCP history equal, by Zeek version profile (* = profile picked from #open):')
    print()
    print('| scenario | #open | 25 | 26 | 30 |')
    print('|---|---|---|---|---|')
    for sc in scenarios:
        log = os.path.join(iot_dir, sc, 'bro', 'conn.log.labeled')
        cells = []
        for v in (25, 26, 30):
            t = {}
            compare(out_dir, iot_dir, sc, t, collections.defaultdict(list), v)
            c = t.get(('tcp', 'history'), {'n': 0, 'ok': 0})
            cells.append('%d/%d%s' % (c['ok'], c['n'], '*' if v == profile_of(log) else ''))
        opened = next(l.split('\t')[1].strip() for l in open(log) if l.startswith('#open'))
        print('| %s | %s | %s |' % (sc, opened[:10], ' | '.join(cells)))
    print()
    total = {}
    examples = collections.defaultdict(list)
    for sc in scenarios:
        compare(out_dir, iot_dir, sc, total, examples)
    print('scenarios: ' + ', '.join(scenarios))
    print()
    for k, v in sorted(total.pop('stats').items()):
        print('- %s: %d' % (k, v))
    print()
    why = total.pop('why', {})
    waits = total.pop('wait', {})
    for k, v in sorted(total.pop('source', {}).items()):
        print('- final records from the %s: %d' % (k, v))
    print()
    print('time from the last packet to deadline_ns (when a scan of the map would output the connection):')
    print()
    print('| proto | conn_state | rows | no deadline | min s | median s | max s |')
    print('|---|---|---|---|---|---|---|')
    for (proto, state), w in sorted(waits.items(), key=lambda kv: -len(kv[1])):
        ws = sorted(x for x in w if x is not None)
        med = ws[len(ws) // 2] if ws else float('nan')
        print('| %s | %s | %d | %d | %.3f | %.3f | %.3f |' % (proto, state, len(w), len(w) - len(ws),
              ws[0] if ws else float('nan'), med, ws[-1] if ws else float('nan')))
    print()
    print('| proto | field | matched rows | equal | rate |')
    print('|---|---|---|---|---|')
    for (proto, f), c in sorted(total.items()):
        print('| %s | %s | %d | %d | %.2f%% |' % (proto, f, c['n'], c['ok'], 100 * c['ok'] / c['n']))
    print()
    print('| proto | field | mismatch | rows |')
    print('|---|---|---|---|')
    for (proto, f, w), n in sorted(why.items()):
        print('| %s | %s | %s | %d |' % (proto, f, w, n))
    print()
    for k, ex in examples.items():
        print('examples %s:' % (k,))
        for e in ex:
            print('  ' + ' '.join(str(x) for x in e))


if __name__ == '__main__':
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    default = ['CTU-IoT-Malware-Capture-8-1', 'CTU-IoT-Malware-Capture-20-1', 'CTU-IoT-Malware-Capture-21-1',
               'CTU-Honeypot-Capture-4-1', 'CTU-Honeypot-Capture-7-1/Somfy-01', 'CTU-IoT-Malware-Capture-3-1']
    main(sys.argv[1], sys.argv[2], sys.argv[3:] or default)
