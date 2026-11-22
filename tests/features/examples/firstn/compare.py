"""First N packets (nPrint): wnc-gw records against the header bytes Python takes from the same pcap.

python3 -I compare.py <pcap> <records.jsonl> [N]
  Reference: for each flow (both directions, one key), its first N IPv4 packets that carry a TCP or UDP
  header; the IPv4 header (IHL × 4 bytes) and the TCP (data offset × 4) or UDP (8) header, byte by byte.
  Also prints the nPrint row of one record (header bits as 1/0, -1 past the header).
"""
import collections
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import pcapref  # noqa: E402


def reference(path, n):
    count, out = collections.Counter(), {}
    for _, b in pcapref.frames(path):
        p = pcapref.parse(b)
        if p is None or not p['has_l4']:
            continue
        key = pcapref.flow_key(p)
        index = count[key]
        count[key] += 1
        if index >= n:
            continue
        l4 = 14 + p['ip_len']
        if p['proto'] == 6:
            if len(b) < l4 + 13:
                continue
            l4_len = (b[l4 + 12] >> 4) * 4
            if l4_len < 20:
                continue
        else:
            l4_len = 8
        if len(b) < l4 + l4_len:
            continue
        out[(key, index)] = {
            'saddr': pcapref.ip(p['saddr']), 'daddr': pcapref.ip(p['daddr']), 'sport': p['sport'], 'dport': p['dport'],
            'ip_len': p['ip_len'], 'l4_len': l4_len,
            'ip': list(b[14:l4]) + [0] * (60 - p['ip_len']), 'l4': list(b[l4:l4 + l4_len]) + [0] * (60 - l4_len),
        }
    return out, count


def nprint_bits(header, length, width):
    bits = []
    for i in range(width):
        bits.extend([(header[i] >> (7 - k)) & 1 for k in range(8)] if i < length else [-1] * 8)
    return bits


def main():
    pcap, records = sys.argv[1], sys.argv[2]
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 5
    ref, flows = reference(pcap, n)
    rows = [json.loads(line) for line in open(records) if line.startswith('{')]
    got = {}
    dup = 0
    for r in rows:
        p = {'saddr': bytes(map(int, r['saddr'].split('.'))), 'daddr': bytes(map(int, r['daddr'].split('.'))),
             'sport': r['sport'], 'dport': r['dport'], 'proto': r['proto']}
        k = (pcapref.flow_key(p), r['index'])
        dup += k in got
        got[k] = r
    fields = ('saddr', 'daddr', 'sport', 'dport', 'ip_len', 'l4_len', 'ip', 'l4')
    same = sum(1 for k, r in got.items() if k in ref and all(r[f] == ref[k][f] for f in fields))
    missing = [k for k in ref if k not in got]
    extra = [k for k in got if k not in ref]
    differ = [k for k in got if k in ref and any(got[k][f] != ref[k][f] for f in fields)]
    byte_total = sum(ref[k]['ip_len'] + ref[k]['l4_len'] for k in got if k in ref)
    byte_same = sum(sum(1 for i in range(ref[k]['ip_len']) if got[k]['ip'][i] == ref[k]['ip'][i])
                    + sum(1 for i in range(ref[k]['l4_len']) if got[k]['l4'][i] == ref[k]['l4'][i]) for k in got if k in ref)
    print(f'flows {len(flows)}, reference records {len(ref)}, wnc-gw records {len(rows)} (duplicate keys {dup})')
    print(f'  same in every field and byte: {same}/{len(ref)} ({100 * same / max(1, len(ref)):.3f}%)')
    print(f'  header bytes equal: {byte_same}/{byte_total}')
    print(f'  missing {len(missing)}, extra {len(extra)}, differ {len(differ)}')
    for what, ks in (('missing', missing), ('extra', extra), ('differ', differ)):
        if ks:
            print(f'    first {what}: {ks[0]}')
    drops = max((r['drops'] for r in rows), default=0)
    print(f'  largest drops field: {drops}')
    by_index = collections.Counter(k[1] for k in got)
    print('  records by index:', dict(sorted(by_index.items())))
    if rows:
        r = rows[0]
        bits = nprint_bits(r['ip'], r['ip_len'], 60) + nprint_bits(r['l4'], r['l4_len'], 60 if r['proto'] == 6 else 8)
        print(f'  nPrint row of the first record: {len(bits)} columns, first 24 {bits[:24]}')


if __name__ == '__main__':
    main()
