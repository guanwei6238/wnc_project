#!/usr/bin/env python3
"""CIC-DDoS2019 01-12 (dev only): per-window metric distributions for rule thresholds (definitions in METHOD.md).

flows: one streaming pass over the labeled conn log -> <work>/flows.tsv
pcap:  read chosen pcap pieces out of the zips (streamed, never unpacked to disk) -> <work>/pcap_<piece>.json
       and print what the packets look like (ports, dsize, first bytes, fragments, flags)
merge: flows.tsv + pcap_*.json -> cicddos2019.tsv
Usage: python3 -I cicddos2019.py flows|merge <work>   |   python3 -I cicddos2019.py pcap <work> <piece>...
"""
import glob
import json
import os
import re
import struct
import sys
import zipfile
from collections import Counter, defaultdict, deque

D = os.path.expanduser('~/datasets/cicddos2019')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cicddos2019.tsv')
ATK, VIC = '172.16.0.5', '192.168.50.1'
WINDOWS = (1, 10, 60)
# Pieces used, by label; BENIGN pieces are the ones that span a long time (attacker packets are left out of them).
PIECES = {'DrDoS_NTP': (5, 100), 'DrDoS_DNS': (250, 300), 'DrDoS_LDAP': (400, 430), 'DrDoS_MSSQL': (455, 465),
          'DrDoS_NetBIOS': (475, 480), 'DrDoS_SNMP': (520, 550), 'DrDoS_SSDP': (575, 585), 'DrDoS_UDP': (600, 610),
          'UDP-lag': (617,), 'Syn': (618, 619), 'TFTP': (621, 650, 750, 815)}
BENIGN = (0, 378, 443, 474, 486, 571, 592, 617, 620, 817, 818)


def dist(h):
    """Nearest-rank percentiles of a {value: count} histogram."""
    n = sum(h.values())
    want = [(p, max(1, -(-n * p // 1000))) for p in (500, 900, 990, 999)]
    res, seen, i = [], 0, 0
    for v in sorted(h):
        seen += h[v]
        while i < 4 and seen >= want[i][1]:
            res.append(v)
            i += 1
    return n, *res, max(h)


def flows(work):
    hist = defaultdict(Counter)          # (label, metric, window) -> {value: windows}
    acc = {w: {} for w in WINDOWS}       # window -> label -> (Counter of flow tuples, unanswered tuples, packets)
    cur = {w: None for w in WINDOWS}
    pkts = {w: defaultdict(Counter) for w in WINDOWS}   # flow packets spread over the flow's duration

    def flush(w):
        for lab, (tup, una) in acc[w].items():
            m = defaultdict(Counter)
            sp, sh = defaultdict(set), defaultdict(set)
            for (s, d, p, pr), n in tup.items():
                ben = lab == 'Benign'
                if ben or s == ATK:
                    m['src_new_flows_' + pr][s] += n
                    m['svc_flows_' + pr][s, d, p] += n
                    m['dst_flows_' + pr][d, p] += n
                    m['dstip_flows_' + pr][d] += n
                    sp[s, d].add(p)
                    sh[s, p].add(d)
                    if pr == 'tcp':
                        m['_tcp'][s] += n
            for s, n in una.items():
                if lab == 'Benign' or s == ATK:
                    m['src_unanswered_n'][s] = n
                    if m['_tcp'][s] >= 5:
                        m['src_unanswered_pct_ge5'][s] = round(100 * n / m['_tcp'][s])
            m.pop('_tcp', None)
            m['src_ports'] = {k: len(v) for k, v in sp.items()}
            m['src_hosts'] = {k: len(v) for k, v in sh.items()}
            for name, c in m.items():
                hist[lab, name, w].update(c.values())
        acc[w] = {}

    with open(f'{D}/conn/0112.conn.log.labeled') as f:
        for line in f:
            if line[0] == '#':
                continue
            c = line.rstrip('\n').split('\t')
            ts = float(c[0])
            lab = c[22] if c[21] == 'Malicious' else 'Benign'
            s, d, pr = c[2], c[4], c[6]
            if s in ('8.6.0.1', '8.0.6.4'):      # ARP frames that CICFlowMeter parsed as IP
                continue
            k = (s, d, c[5], pr)
            una = pr == 'tcp' and c[18] == '0'
            for w in WINDOWS:
                b = int(ts // w)
                if b != cur[w]:
                    flush(w)      # the log is one CSV after another: time goes back twice, at file boundaries
                    cur[w] = b
                a = acc[w].get(lab)
                if a is None:
                    a = acc[w][lab] = (Counter(), Counter())
                a[0][k] += 1
                if una:
                    a[1][s] += 1
                if lab != 'Benign' and s == ATK:
                    n, dur = int(c[16]), float(c[8])
                    e = int((ts + dur) // w)
                    q = pkts[w][lab, pr]
                    if e == b:
                        q[b] += n
                    else:
                        for i in range(b, e + 1):
                            q[i] += n / (e - b + 1)
    for w in WINDOWS:
        flush(w)
        for (lab, pr), q in pkts[w].items():
            hist[lab, f'dst_pkts_est_{pr}', w].update(round(v / 2) for v in q.values())   # / 2: every packet is captured twice
    with open(f'{work}/flows.tsv', 'w') as o:
        for (lab, name, w), h in sorted(hist.items()):
            print('cicddos2019', lab, name, w, *dist(h), sep='\t', file=o)


# What each reflected answer looks like; used to count packets a payload rule would match (dst port and src port ignored).
def signature(pl, dsize):
    h = pl[:4]
    if len(pl) >= 4 and h[0] & 0x87 == 0x87 and h[2] in (2, 3) and h[3] == 0x2a:
        return 'ntp_monlist'
    if pl[:1] == b'\x05' and pl[3:13] == b'ServerName':
        return 'mssql'
    if pl[:9] == b'HTTP/1.1 ' and b'\r\n' in pl:
        return 'ssdp'
    if pl[:1] == b'\x30' and b'\x02\x01\x01\x64' in pl[:14]:
        return 'cldap'
    if pl[:1] == b'\x30' and b'\x04\x06public\xa2' in pl[:20]:
        return 'snmp_resp'
    if len(pl) > 50 and pl[2] & 0x80 and pl[12:15] == b'\x20CK':
        return 'nbstat'
    if len(pl) > 12 and pl[2] & 0x80 and pl[4:6] == b'\0\1' and pl[6:8] != b'\0\0':
        i = 12
        while i < len(pl) and pl[i] and pl[i] < 64:
            i += pl[i] + 1
        return 'dns_any' if pl[i:i + 5] == b'\0\0\xff\0\1' else 'dns_big' if dsize > 1000 else 'dns_resp'
    if h[:2] == b'\0\3' and h[2:4] != b'\0\0' and 4 <= dsize <= 516:
        return 'tftp_block1' if h[2:4] == b'\0\1' else 'tftp_data'
    if not pl.strip(b'\0') and dsize >= 8:
        return 'zeros'
    return 'other'


def records(piece):
    for p in sorted(glob.glob(f'{D}/zips/PCAP-01-12_*.zip')):
        z = zipfile.ZipFile(p)
        for n in z.namelist():
            m = re.search(r'_(\d+)$', n)
            if m and int(m[1]) == piece:
                with z.open(n) as f:
                    e = '<' if f.read(24)[0] in (0xd4, 0x4d) else '>'
                    hdr, buf = struct.Struct(e + 'IIII'), b''
                    while chunk := f.read(8 << 20):
                        buf += chunk
                        pos, end = 0, len(buf)
                        while pos + 16 <= end:
                            sec, _, incl, _ = hdr.unpack_from(buf, pos)
                            if pos + 16 + incl > end:
                                break
                            yield sec, buf[pos + 16:pos + 16 + incl]
                            pos += 16 + incl
                        buf = buf[pos:]
                return
    sys.exit(f'piece {piece} not found')


def pcap(work, piece):
    atk, ben = Counter(), Counter()      # (second, metric, key) -> packets
    look = defaultdict(Counter)
    example, first, last = {}, None, 0
    ips = {}
    recent, seen, dup = deque([b''] * 64), Counter({b'': 64}), 0
    for sec, b in records(piece):
        first = first or sec
        last = sec
        # The capture holds nearly every packet twice (same bytes incl. IP ID, a few packets apart): count it once.
        if seen[b]:
            dup += 1
            continue
        old = recent.popleft()
        seen[old] -= 1
        if not seen[old]:
            del seen[old]
        recent.append(b)
        seen[b] += 1
        if b[12:14] != b'\x08\x00' or len(b) < 34:
            continue
        s, d = b[26:30], b[30:34]
        s = ips.get(s) or ips.setdefault(s, '.'.join(map(str, s)))
        d = ips.get(d) or ips.setdefault(d, '.'.join(map(str, d)))
        if s == ATK and d == VIC:
            t = atk
        elif ATK in (s, d):
            continue
        else:
            t = ben
        pr, frag = b[23], (b[20] << 8 | b[21])
        off, more = frag & 0x1fff, frag & 0x2000
        o = 14 + (b[14] & 15) * 4
        names = []
        if off or more:
            names.append('dst_pkts_ipfrag')
        if pr == 1:
            names.append('dst_pkts_icmp')
        elif pr == 6 and not off and len(b) >= o + 16:
            fl = b[o + 13] & 0x3f
            names.append('dst_pkts_tcp')
            kind = {2: 'synonly', 16: 'ackonly', 5: 'rstfin', 24: 'pshack'}.get(fl)
            if kind:
                names.append('dst_pkts_' + kind)
            if t is atk:
                look['tcpflags', 0][fl] += 1
                if fl == 2:
                    look['syn_window,hdrlen', 0][struct.unpack_from('>H', b, o + 14)[0], (b[o + 12] >> 4) * 4] += 1
                    look['syn_dport', 0][struct.unpack_from('>H', b, o + 2)[0]] += 1
                    look['time_syn_per_10s', 0][sec // 10 * 10] += 1
        elif pr == 17:
            if off:
                names.append('dst_pkts_udp_laterfrag')
            else:
                sp, dp, ln = struct.unpack_from('>HHH', b, o)
                pl, ds = b[o + 8:o + 8 + max(0, ln - 8)], ln - 8
                sig = signature(pl, ds)
                names += ['dst_dgrams_udp', 'dst_dgrams_sig_' + sig]     # datagrams = what Suricata sees after defrag
                if ds >= 200:
                    names.append('dst_dgrams_udp_ge200')
                if ds >= 1000:
                    names.append('dst_dgrams_udp_ge1000')
                if sp in (53, 123):
                    names.append(f'dst_dgrams_udp_sp{sp}')
                if t is atk:
                    look['sig', 0][sig] += 1
                    look['time_per_10s', sig][sec // 10 * 10] += 1
                    look['dsize', sig][ds] += 1
                    look['sport', sig][sp] += 1
                    look['dport', sig][dp] += 1
                    if sig not in example:
                        example[sig] = (sp, dp, ds, pl[:64].hex())
                else:
                    look['benign_sig (sport, dport)', sig][sp if sp < 1024 else 0, dp if dp < 10000 else 0] += 1
        for n in names:
            t[sec, n, d] += 1
    json.dump({'first': first, 'last': last, 'atk': [[*k, v] for k, v in atk.items()],
               'ben': [[*k, v] for k, v in ben.items()] if piece in BENIGN else []}, open(f'{work}/pcap_{piece}.json', 'w'))
    print(f'== piece {piece}, {first}..{last}, exact duplicates dropped {dup}')
    for k in sorted(look, key=str):
        print('  ', k, 'distinct', len(look[k]), 'min', min(look[k]), 'max', max(look[k]), look[k].most_common(6))
    for k, v in example.items():
        print('   example', k, v)


def merge(work):
    hist = defaultdict(Counter)
    lab_of = {p: lab for lab, ps in PIECES.items() for p in ps}
    bensum = {w: Counter() for w in WINDOWS}
    for path in glob.glob(f'{work}/pcap_*.json'):
        piece = int(re.search(r'pcap_(\d+)', path)[1])
        j = json.load(open(path))
        for w in WINDOWS:
            for sec, m, k, v in j['ben']:
                bensum[w][sec // w, m, k] += v
            if piece in lab_of:
                agg = Counter()
                for sec, m, k, v in j['atk']:
                    b = sec // w
                    if b * w > j['first'] and (b + 1) * w <= j['last']:    # only windows the piece covers completely
                        agg[b, m] += v
                for (b, m), v in agg.items():
                    hist[lab_of[piece], m, w][v] += 1
    for w in WINDOWS:
        for (b, m, k), v in bensum[w].items():
            hist['Benign', m, w][v] += 1
    rows = [line.rstrip('\n').split('\t') for line in open(f'{work}/flows.tsv')]
    rows += [['cicddos2019', lab, m, str(w), *map(str, dist(h))] for (lab, m, w), h in hist.items()]
    rows.sort(key=lambda r: (r[2], r[1] != 'Benign', r[1], int(r[3])))
    with open(OUT, 'w') as o:
        print('dataset label metric window n p50 p90 p99 p99.9 max'.replace(' ', '\t'), file=o)
        for r in rows:
            print(*r, sep='\t', file=o)


cmd, work = sys.argv[1:3]
if cmd == 'pcap':
    for x in sys.argv[3:]:
        pcap(work, int(x))
else:
    {'flows': flows, 'merge': merge}[cmd](work)
