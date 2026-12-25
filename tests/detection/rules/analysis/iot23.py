#!/usr/bin/env python3
"""IoT-23 indicator distributions (definitions: METHOD.md). Streams its input, standard library only.

  iot23.py conn  <scenario> <conn.log.labeled[.gz]> <out.json> [max flows]
  iot23.py pcap  <scenario> <pcap[.gz]> <out.json> [conn.log]   packets per destination; with a conn.log only the
                                                              targets of its DDoS label, without one every destination
                                                              (label "benign"), plus flows rebuilt from the pcap
  iot23.py syn   <scenario> <pcap[.gz]> <out.json> [max SYNs] every SYN an inside host sends: how many carry no TCP
                                                              option, and how many have sequence number == target IP
  iot23.py gaps  <conn.log.labeled[.gz]>                      seconds between two flows of a C&C / Attack / DDoS key
  iot23.py merge <out.tsv> <json>...

Sources outside RFC1918 are left out of the per-source indicators (the gateway sees the inside device).
"""
import collections, gzip, json, struct, sys

WINDOWS = (1, 10, 60, 600, 3600)
LAG = 300          # conn.log is ordered by flow end: a window is closed this long after its end


def private(ip):
    return ip.startswith(('192.168.', '10.')) or (ip.startswith('172.') and 16 <= int(ip.split('.')[1]) <= 31)


class Windows:
    """value per (metric, window, label, key); a closed window only leaves its value in a histogram."""

    def __init__(self):
        self.open = {w: {} for w in WINDOWS}
        self.hist = collections.defaultdict(collections.Counter)
        self.now = 0.0
        self.late = 0

    def tick(self, ts):
        if ts <= self.now:
            return
        same, self.now = int(ts) == int(self.now), ts
        if same:
            return
        for w, buckets in self.open.items():
            if len(buckets) > 1:
                for b in [b for b in buckets if (b + 1) * w < ts - LAG]:
                    self.close(w, buckets.pop(b))

    def bucket(self, w, ts):
        b = int(ts // w)
        if (b + 1) * w < self.now - LAG:
            return None
        return self.open[w].setdefault(b, {})

    def close(self, w, d):
        for (metric, label, *_), v in d.items():
            if type(v) is set:
                v = len(v)
            elif type(v) is list:                # [tcp flows, unanswered]
                self.hist[label, 'src_unanswered_n', w][v[1]] += 1
                if v[0] >= 10:
                    self.hist[label, 'src_unanswered_ratio(>=10 flows)', w][round(v[1] / v[0], 3)] += 1
                continue
            self.hist[label, metric, w][v] += 1

    def finish(self):
        for w, buckets in self.open.items():
            for d in buckets.values():
                self.close(w, d)
            buckets.clear()

    def flow(self, ts, label, src, dst, dport, proto, unanswered, syns):
        self.tick(ts)
        inside = private(src)
        for w in WINDOWS:
            if w > 60 and 'C&C' not in label and 'benign' not in label:
                break                            # the long windows only matter for C&C, and scans would fill memory
            d = self.bucket(w, ts)
            if d is None:
                self.late += 1
                return
            k = ('dst_flows', label, dst, dport, proto)
            d[k] = d.get(k, 0) + 1
            if not inside:
                continue
            for k in (('src_new_flows_' + proto, label, src), ('svc_flows', label, src, dst, dport, proto)):
                d[k] = d.get(k, 0) + 1
            if proto == 'icmp':
                continue
            d.setdefault(('src_ports', label, src, dst), set()).add(dport)
            d.setdefault(('src_hosts_' + proto, label, src, dport), set()).add(dst)
            if proto == 'tcp':
                u = d.setdefault(('unanswered', label, src), [0, 0])
                u[0] += 1
                u[1] += unanswered
                k = ('src_port_syn_pkts', label, src, dport)     # what a flags:S rule on that port counts by_src
                d[k] = d.get(k, 0) + syns
                if unanswered:
                    k = ('svc_unanswered', label, src, dst, dport)
                    d[k] = d.get(k, 0) + 1


def opened(path):
    return gzip.open(path, 'rb') if path.endswith('.gz') else open(path, 'rb')


def conn_rows(path, limit=0):
    n = 0
    with opened(path) as f:
        for line in f:
            if line[:1] == b'#':
                continue
            p = line.decode('ascii', 'replace').rstrip('\n').split('\t')
            tail = p[-1].split()
            if len(p) < 20 or len(tail) < 2:
                continue
            label = tail[-1] if tail[-2].lower() == 'malicious' else 'benign'
            yield p, label
            n += 1
            if n == limit:
                return


def run_conn(scenario, path, out, limit=0):
    W, n = Windows(), collections.Counter()
    for p, label in conn_rows(path, limit):
        n[label] += 1
        proto, state = p[6], p[11]
        # "unanswered": nothing came back (S0), or the target refused (REJ)
        W.flow(float(p[0]), label, p[2], p[4], p[5], proto, state in ('S0', 'REJ'),
               max(1, int(p[16])) if state == 'S0' else 1)
    W.finish()
    save(scenario, W, n, out)


def packets(path):
    with opened(path) as f:
        head = f.read(24)
        e = '<' if head[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        frac = 1e-9 if head[:4] in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d') else 1e-6
        rec = struct.Struct(e + 'IIII')
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            s, u, cap, _ = rec.unpack(h)
            d = f.read(cap)
            if len(d) < cap:
                return
            if d[12:14] == b'\x08\x00' and len(d) >= 34:
                yield s + u * frac, d


def kind(proto, d, l4):
    if proto == 17:
        return 'udp'
    if proto == 1:
        return 'icmp'
    if proto != 6 or len(d) < l4 + 14:
        return None
    fl = d[l4 + 13] & 0x3f
    return {0x02: 'syn', 0x10: 'ack', 0x18: 'pshack', 0x05: 'rstfin', 0x12: 'synack', 0x11: 'finack',
            0x04: 'rst', 0x14: 'rstack'}.get(fl, 'tcp_%02x' % fl)


def run_pcap(scenario, path, out, conn=None):
    targets = None
    if conn:
        targets = {p[4] for p, label in conn_rows(conn) if label == 'DDoS'}
    label = 'DDoS' if conn else 'benign'
    W, n, seen, ips = Windows(), collections.Counter(), {}, {}
    for ts, d in packets(path):
        ihl = 14 + (d[14] & 15) * 4
        proto = d[23]
        dst = ips.get(d[30:34]) or ips.setdefault(d[30:34], '.'.join(map(str, d[30:34])))
        W.tick(ts)
        if targets is not None and dst not in targets:
            continue
        k = kind(proto, d, ihl)
        if not k:
            continue
        n[k] += 1
        for w in WINDOWS[:3]:
            b = W.bucket(w, ts)
            if b is None:
                break
            for key in (('dst_pkts_' + k, label, dst), ('dst_pkts_all', label, dst, proto)):
                b[key] = b.get(key, 0) + 1
        if targets is None and proto in (6, 17) and len(d) >= ihl + 14:
            src = '.'.join(map(str, d[26:30]))
            sp, dp = struct.unpack_from('>HH', d, ihl)
            t, r = (src, sp, dst, dp, proto), (dst, dp, src, sp, proto)
            new = k == 'syn' if proto == 6 else ts - max(seen.get(t, 0), seen.get(r, 0)) > 60
            if new and not (proto == 6 and ts - seen.get(t, 0) < 10):      # a SYN sent again is the same flow
                W.flow(ts, 'benign(pcap flows)', src, dst, str(dp), 'tcp' if proto == 6 else 'udp', False, 1)
            seen[t] = ts
    W.finish()
    save(scenario, W, n, out)


def run_syn(scenario, path, out, limit=0):
    W, n, first = Windows(), collections.Counter(), None
    for ts, d in packets(path):
        ihl = 14 + (d[14] & 15) * 4
        if d[23] != 6 or len(d) < ihl + 20 or d[ihl + 13] & 0x3f != 2:
            continue
        src = '.'.join(map(str, d[26:30]))
        if not private(src):
            continue
        W.tick(ts)
        first = first or ts
        plain, dport = d[ihl + 12] >> 4 == 5, struct.unpack_from('>H', d, ihl + 2)[0]
        n['syn'] += 1
        n['no option'] += plain
        n['seq == target'] += d[ihl + 4:ihl + 8] == d[30:34]
        n['no option, dport %d' % dport if plain else 'options'] += 1
        for w in WINDOWS[:3]:
            b = W.bucket(w, ts)
            if b is None:
                break
            for k in [('src_syn_pkts', 'benign' if limit < 0 else 'all SYN', src)] + \
                     ([('src_syn_no_option', 'benign' if limit < 0 else 'all SYN', src)] if plain else []):
                b[k] = b.get(k, 0) + 1
        if n['syn'] == limit:
            break
    if first:
        n['seconds'] = round(W.now - first)
    W.finish()
    save(scenario, W, collections.Counter(dict(n.most_common(20))), out)


def gaps(path):
    keys = collections.defaultdict(list)
    for p, label in conn_rows(path):
        if 'C&C' in label or label in ('Attack', 'DDoS', 'FileDownload'):
            keys[label, p[2], p[4], p[5] + '/' + p[6]].append((float(p[0]), p[11]))
    for k, v in sorted(keys.items(), key=lambda x: -len(x[1]))[:12]:
        v.sort()
        g = sorted(b[0] - a[0] for a, b in zip(v, v[1:]))
        q = [round(g[int(x * (len(g) - 1))], 2) for x in (.1, .5, .9, 1)] if g else '-'
        print(*k, 'flows', len(v), 'gap p10/p50/p90/max', q, dict(collections.Counter(s for _, s in v)))


def save(scenario, W, n, out):
    json.dump({'scenario': scenario, 'n': n, 'late': W.late,
               'hist': [[*k, sorted(c.items())] for k, c in W.hist.items()]}, open(out, 'w'))


# the label of these does not describe the traffic, see iot23.md
RELABEL = {('17-1', 'DDoS'): 'DDoS(17-1: scan of port 52869)',
           ('34-1', 'PartOfAHorizontalPortScan'): 'PartOfAHorizontalPortScan(34-1: SYN flood)'}


def merge(out, files):
    total = collections.defaultdict(collections.Counter)
    for f in files:
        j = json.load(open(f))
        print(j['scenario'], j['n'], 'late', j['late'], file=sys.stderr)
        device = j['scenario'].startswith(('H', 'Somfy'))
        for label, metric, w, items in j['hist']:
            if 'pcap flows' in label and 'unanswered' in metric:
                continue                         # not looked at when flows are rebuilt from a pcap
            label = RELABEL.get((j['scenario'], label), label)
            if label.startswith('benign'):
                label = label.replace('benign', 'benign:devices' if device else 'benign:infected-scenarios')
            for v, c in items:
                total['iot23', label, metric, w][v] += c
                total['iot23/' + j['scenario'], label, metric, w][v] += c
    with open(out, 'w') as f:
        f.write('dataset\tlabel\tmetric\twindow\tn\tp50\tp90\tp99\tp99.9\tmax\n')
        for k in sorted(total):
            items, n = sorted(total[k].items()), sum(total[k].values())
            row, acc, qs = [], 0, [.5, .9, .99, .999]
            for v, c in items:
                acc += c
                while qs and acc >= qs[0] * n:
                    row.append(v)
                    qs.pop(0)
            f.write('\t'.join(map(str, (*k, n, *row, items[-1][0]))) + '\n')


if __name__ == '__main__':
    cmd, *a = sys.argv[1:]
    if cmd == 'conn':
        run_conn(a[0], a[1], a[2], int(a[3]) if len(a) > 3 else 0)
    elif cmd == 'pcap':
        run_pcap(*a)
    elif cmd == 'syn':
        run_syn(a[0], a[1], a[2], int(a[3]) if len(a) > 3 else 0)
    elif cmd == 'gaps':
        gaps(a[0])
    elif cmd == 'merge':
        merge(a[0], a[1:])
    else:
        sys.exit(__doc__)
