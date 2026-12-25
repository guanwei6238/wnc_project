#!/usr/bin/env python3
"""Cut one short pcap per rule for the live test: the packets that made the rule fire in the offline run, plus the start of that connection.

Usage: python3 -I live_slices.py <out dir> <seconds before the alert> <sources.tsv>     (sources: name, pcap, HOME_NET)  with <eve dir>/<name>/eve.json next to it
For every sid the source with the smallest pcap_cnt is used. Written for a two-port gateway without touching the detection:
the inside gets MAC 02:..:01 and the outside 02:..:02, the IP checksum is recomputed (IoT-23 has 0, br_netfilter drops those),
TCP frames over 1514 bytes (captured after GRO) are split. index.tsv: sid, file, packets, HOME_NET, source, seconds.
"""
import collections
import ipaddress
import json
import os
import struct
import sys

IN, OUT = b'\x02\0\0\0\0\x01', b'\x02\0\0\0\0\x02'
KEEP = 20000        # packets before the alert at most


def checksum(h):
    s = sum(struct.unpack('>%dH' % (len(h) // 2), h))
    s = (s & 0xffff) + (s >> 16)
    return ~(s + (s >> 16)) & 0xffff


def ip4(b):
    o = 14
    t = b[12:14]
    while t == b'\x81\0':
        t = b[o + 2:o + 4]; o += 4
    return o if t == b'\x08\0' and len(b) >= o + 20 else None


def tuple5(b, o):
    p = b[o + 9]; q = o + (b[o] & 15) * 4
    ports = b[q:q + 4] if p in (6, 17) and not (b[o + 6] & 0x1f or b[o + 7]) else b'\0' * 4
    a, c = b[o + 12:o + 16] + ports[:2], b[o + 16:o + 20] + ports[2:]
    return p, min(a, c), max(a, c)


def frames(b, o, inside):
    """the packet as untagged Ethernet frames of at most 1514 bytes"""
    n = struct.unpack_from('>H', b, o + 2)[0] or len(b) - o
    ip = bytearray(b[o:o + n]); ih = (ip[0] & 15) * 4
    eth = (OUT + IN if inside else IN + OUT) + b'\x08\0'
    if len(ip) > 1500:
        if ip[9] != 6:
            return []
        th = (ip[ih + 12] >> 4) * 4; head, data = ip[:ih + th], ip[ih + th:]; seq = struct.unpack_from('>I', head, ih + 4)[0]; out = []
        for i in range(0, len(data), 1448):
            h = bytearray(head); d = data[i:i + 1448]
            struct.pack_into('>I', h, ih + 4, seq + i & 0xffffffff)
            if i + 1448 < len(data):
                h[ih + 13] &= ~9
            struct.pack_into('>H', h, 2, len(h) + len(d)); out.append(h + d)
    else:
        struct.pack_into('>H', ip, 2, len(ip)); out = [ip]
    for p in out:
        p[10:12] = b'\0\0'; p[10:12] = struct.pack('>H', checksum(bytes(p[:ih])))
    return [eth + bytes(p) for p in out]


def main():
    outdir, before = sys.argv[1], float(sys.argv[2])
    best = {}
    for line in open(sys.argv[3]):
        name, pcap, home = line.rstrip('\n').split('\t')
        eve = os.path.join(os.path.dirname(sys.argv[3]), name, 'eve.json')
        for e in map(json.loads, open(eve)):
            if e.get('event_type') != 'alert' or e.get('pcap_cnt') is None:
                continue
            sid = e['alert']['signature_id']
            if sid not in best or e['pcap_cnt'] < best[sid][0]['pcap_cnt']:
                best[sid] = (e, name, pcap, home)
    os.makedirs(outdir, exist_ok=True)
    index = open(os.path.join(outdir, 'index.tsv'), 'w')
    by_pcap = collections.defaultdict(list)
    for sid, v in best.items():
        by_pcap[v[2]].append((v[0]['pcap_cnt'], sid, v))
    for pcap, wanted in sorted(by_pcap.items()):
        wanted.sort(); states = []
        for cnt, sid, (e, name, _, home) in wanted:
            nets = [ipaddress.ip_network(x) for x in home.strip('[]').split(',')] if home != 'any' else [ipaddress.ip_network(e['dest_ip'])]
            a, b = (ipaddress.ip_address(e[k]).packed + struct.pack('>H', e.get(p) or 0) for k, p in (('src_ip', 'src_port'), ('dest_ip', 'dest_port')))
            states.append((cnt, sid, name, home, [(int(n.network_address), int(n.netmask)) for n in nets], (min(a, b), max(a, b)), collections.deque(maxlen=KEEP), []))
        f = open(pcap, 'rb', 1 << 22); g = f.read(24); ns = g[:4] == b'\x4d\x3c\xb2\xa1'; k = 0
        while states:
            h = f.read(16)
            if len(h) < 16:
                break
            s, u, c, _ = struct.unpack('<IIII', h); b = f.read(c); k += 1; t = s + u / (1e9 if ns else 1e6); o = ip4(b)
            if o is None:
                continue
            key = tuple5(b, o)[1:]
            for st in states:
                q = st[6]
                if key == st[5] and len(st[7]) < 2000:
                    st[7].append((k, t, b, o))
                q.append((k, t, b, o))
                while q and q[0][1] < t - before:
                    q.popleft()
            while states and k >= states[0][0] + 50:
                cnt, sid, name, home, nets, _, q, flow = states.pop(0)
                pk = sorted({p[0]: p for p in [*flow, *q]}.values()); n = 0
                path = os.path.join(outdir, f'{sid}.pcap'); last = None; clock = 0.0
                with open(path, 'wb') as w:
                    w.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                    for _, t, b, o in pk:
                        clock += min(max(t - last, 0), 0.5) if last is not None else 0; last = t
                        src = struct.unpack_from('>I', b, o + 12)[0]
                        for fr in frames(b, o, any(src & m == a for a, m in nets)):
                            w.write(struct.pack('<IIII', int(clock), int(clock % 1 * 1e6), len(fr), len(fr)) + fr); n += 1
                print(sid, f'{sid}.pcap', n, home, name, round(clock, 1), sep='\t', file=index, flush=True)


main()
