#!/usr/bin/env python3
"""CIC-IDS2017 的規則依據分析（切分與指標定義見 METHOD.md）。

  cicids2017.py split                       列出每種攻擊的 dev 時間範圍
  cicids2017.py sample <day> <outdir> [N]   每種攻擊抽 N 條 dev flow，存成 <label>.pcap
  cicids2017.py flow   <day> <out.json>     flow 指標的直方圖
  cicids2017.py pkt    <day> <out.json>     封包指標的直方圖
  cicids2017.py merge  <out.tsv> <json>...  合併直方圖，輸出分布
  cicids2017.py over   <metric> <W> <門檻> <json>...  每個 label 有幾個窗達到門檻

全部重跑：五天各跑 flow 和 pkt，再 merge（兩個並行約 4 分鐘）。

只用標準函式庫；pcap 逐封包讀。hold-out 的 flow 與封包一律丟掉，不列數值。
"""
import json, mmap, os, re, struct, sys
from collections import Counter, defaultdict

ROOT = os.path.expanduser('~/datasets/cicids2017')
DAYS = {'monday': 1499040000, 'tuesday': 1499126400, 'wednesday': 1499212800,
        'thursday': 1499299200, 'friday': 1499385600}       # 當天 00:00 UTC
TZ = 3 * 3600                                               # 當地時間 = UTC - 3
WINS = (1, 10, 60)
HOME = '192.168.10.'
ATK = '172.16.0.1'       # 攻擊者 NAT 後的位址；標成 Benign 但和它有關的當成攻擊殘留，不進 benign


def hms(ts):
    s = int(ts - TZ) % 86400
    return f'{s//3600:02d}:{s//60%60:02d}:{s%60:02d}'


def rows(day):
    with open(f'{ROOT}/conn/{day}.conn.log.labeled') as f:
        for l in f:
            if l[0] == '#':
                continue
            c = l.rstrip('\n').split('\t')
            # ts src sport dst dport proto dur opkts rpkts status type
            yield (float(c[0]), c[2], int(c[3]), c[4], int(c[5]), c[6],
                   float(c[8]) if c[8] != '-' else 0.0,
                   int(c[16]), int(c[18]), c[-2], c[-1])


def family(status, typ):
    # Attempted Botnet（C&C 不再回應的階段）整段都在 Malicious 之後，自成一段
    if typ == 'Botnet' and status == 'Attempted':
        return 'Botnet_(Attempted)'
    return typ


def split(day):
    """family -> (第一條, 最後一條, dev 上限)。範圍取 Malicious flow 的開始時間。"""
    lo, hi = {}, {}
    for r in rows(day):
        if r[9] == 'Benign':
            continue
        f = family(r[9], r[10])
        if r[9] == 'Attempted' and f == r[10]:
            continue
        lo[f] = min(lo.get(f, 9e18), r[0])
        hi[f] = max(hi.get(f, 0), r[0])
    return {f: (lo[f], hi[f], (lo[f] + hi[f]) / 2) for f in lo}


def benign_end(day):
    return 9e18 if day == 'monday' else DAYS[day] + TZ + 12 * 3600


def direction(src, dst):
    a, b = src.startswith(HOME), dst.startswith(HOME)
    return 'int' if a and b else 'out' if a else 'in' if b else 'ext'


# ---------------------------------------------------------------- pcap
def packets(day, tmax):
    """逐封包產生 (ts, frame, wire_len)；只留 IPv4。"""
    with open(f'{ROOT}/pcap/{day}.pcap', 'rb') as f:
        m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        m.madvise(mmap.MADV_SEQUENTIAL)
        off, end, up = 24, len(m), struct.Struct('<IIII').unpack_from
        while off + 16 <= end:
            s, us, cap, wire = up(m, off)
            off += 16
            ts = s + us * 1e-6
            if ts > tmax:
                break
            if m[off + 12:off + 14] == b'\x08\x00':
                yield ts, m[off:off + cap], wire
            off += cap


def ipb(s):
    return bytes(map(int, s.split('.')))


def attack_tuples(day):
    """(srcip dstip sport dport 的 bytes, proto) -> [(start, label, 是否 dev, 是否原方向)]"""
    sp, d = split(day), defaultdict(list)
    P = {'tcp': 6, 'udp': 17, 'icmp': 1}
    for r in rows(day):
        if r[9] == 'Benign' or r[5] not in P:
            continue
        dev = r[0] <= sp[family(r[9], r[10])][2]
        lab = f'{r[9]} {r[10]}'
        a, b = ipb(r[1]), ipb(r[3])
        p, q = struct.pack('>H', r[2]), struct.pack('>H', r[4])
        if r[5] == 'icmp':
            p = q = b'\0\0'
        d[a + b + p + q, P[r[5]]].append((r[0], lab, dev, True))
        d[b + a + q + p, P[r[5]]].append((r[0], lab, dev, False))
    for v in d.values():
        v.sort()
    return d


def pkt_key(fr):
    ihl = (fr[14] & 15) * 4
    pr = fr[23]
    if pr in (6, 17) and not (fr[20] & 0x1f or fr[21]):
        o = 14 + ihl
        return fr[26:34] + fr[o:o + 4], pr
    return fr[26:34] + b'\0\0\0\0', pr


def lookup(v, ts):
    best = v[0]
    for e in v:
        if e[0] > ts + 1e-3:
            break
        best = e
    return best


def tmax_dev(day):
    return max([benign_end(day)] + [c + 60 for _, _, c in split(day).values()])


def cmd_sample(day, outdir, n=12):
    n = int(n)
    tup = attack_tuples(day)
    starts = defaultdict(list)
    for k, v in tup.items():
        for ts, lab, dev, fwd in v:
            if dev and fwd:
                starts[lab].append((ts, k))
    want = {}
    for lab, v in starts.items():
        v.sort()
        for i in range(min(n, len(v))):
            ts, k = v[i * len(v) // min(n, len(v))]
            want[k, ts] = lab
    out = {}
    for ts, fr, wire in packets(day, max(t for _, t in want) + 700):
        k = pkt_key(fr)
        v = tup.get(k)
        if not v:
            continue
        e = lookup(v, ts)
        kk = k if e[3] else (k[0][4:8] + k[0][:4] + k[0][10:12] + k[0][8:10], k[1])
        lab = want.get((kk, e[0]))
        if lab:
            if lab not in out:
                out[lab] = open(f"{outdir}/{day}_{lab.replace(' ', '_')}.pcap", 'wb')
                out[lab].write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
            out[lab].write(struct.pack('<IIII', int(ts), int(ts % 1 * 1e6), len(fr), wire) + fr)
    for f in out.values():
        f.close()


def cmd_split(*_):
    for d in DAYS:
        print(d, 'benign <=', '全天' if d == 'monday' else '12:00:00')
        for f, (a, b, c) in sorted(split(d).items(), key=lambda x: x[1]):
            print(f'  {f:28s} {hms(a)}-{hms(b)}  dev <= {hms(c)}')


# ---------------------------------------------------------------- 直方圖
class Hist:
    """依時間串流累計：每秒一組計數，換窗時把每個 key 的值放進直方圖。"""

    def __init__(self):
        self.h = defaultdict(Counter)           # (label, metric, W) -> {值: 窗數}
        self.cur = {w: {} for w in WINS}
        self.win = {w: None for w in WINS}

    def tick(self, ts):
        t = int(ts)
        if t == self.win[1]:
            return
        for w in WINS:
            if t // w != self.win[w]:
                self.flush(w)
                self.win[w] = t // w

    def flush(self, w):
        c = self.cur[w]
        big = {1: 10, 10: 60}.get(w)
        up = self.cur.get(big)
        for (lab, met, key), v in c.items():
            self.h[lab, met, w][v] += 1
            if up is not None:
                k = (lab, met, key)
                up[k] = up.get(k, 0) + v
        c.clear()

    def add(self, lab, met, key):
        c, k = self.cur[1], (lab, met, key)
        c[k] = c.get(k, 0) + 1

    def done(self):
        for w in WINS:                          # 小窗先沖進大窗
            self.flush(w)
        return self.h


def dump(h, path, extra=None):
    json.dump({'hist': [[*k, sorted(v.items())] for k, v in h.items()],
               'sig': extra or []}, open(path, 'w'))


# ---------------------------------------------------------------- flow 指標
def cmd_flow(day, out):
    sp, bend, fl = split(day), benign_end(day), []
    for r in rows(day):
        if r[5] not in ('tcp', 'udp', 'icmp'):
            continue
        if r[9] == 'Benign':
            if r[0] <= bend and ATK not in (r[1], r[3]):
                fl.append((r[0], 'Benign', *r[1:9]))
        else:
            f = family(r[9], r[10])
            if r[0] <= sp[f][2]:
                fl.append((r[0], f, *r[1:9]))
    h, sig = defaultdict(Counter), Counter()
    for W in WINS:
        cnt, sets, un = Counter(), defaultdict(set), defaultdict(lambda: [0, 0])
        for ts, lab, s, sport, d, dport, pr, dur, op, rp in fl:
            w = int(ts // W)
            tags = ('',)
            if lab in ('Benign', 'Infiltration_-_Portscan'):
                tags = ('', f'[{direction(s, d)}]')
            for t in tags:
                cnt[lab, f'src_new_flows{t}', w, s, pr] += 1
                cnt[lab, f'svc_flows{t}', w, s, d, dport, pr] += 1
                cnt[lab, f'dst_flows{t}', w, d, dport, pr] += 1
                if pr != 'icmp':
                    sets[lab, f'src_ports{t}', w, s, d].add(dport)
                    sets[lab, f'src_hosts{t}', w, s, dport].add(d)
                if pr == 'tcp':
                    u = un[lab, f'src_unanswered{t}', w, s]
                    u[0] += 1
                    u[1] += rp == 0
        for k, v in cnt.items():
            h[k[0], k[1], W][v] += 1
        for k, v in sets.items():
            h[k[0], k[1], W][len(v)] += 1
        for k, (n, u) in un.items():
            h[k[0], k[1], W][u] += 1
            if n >= 10:                         # 比例只看至少 10 條的窗
                h[k[0], k[1].replace('unanswered', 'unanswered_pct'), W][round(100 * u / n)] += 1
    # 週期性：同一 (來源, 目的, port) 整段 dev 的連線間隔，至少 20 次
    gaps = defaultdict(list)
    for f in fl:
        if f[6] == 'tcp':
            gaps[f[1], f[2], f[4], f[5]].append(f[0])
    for (lab, s, d, p), t in gaps.items():
        if len(t) < 20 or (lab == 'Benign' and direction(s, d) != 'out'):
            continue
        t.sort()
        g = sorted(b - a for a, b in zip(t, t[1:]))
        q = lambda x: g[int(x * (len(g) - 1))]
        # 四分位距／中位數（%）：越小越規律
        sig[lab, 'beacon_keys_ge20'] += 1
        sig[lab, 'beacon_gap_ge5s_iqr_le5pct'] += q(.5) >= 5 and q(.75) - q(.25) <= .05 * q(.5)
        if q(.5) > 0:
            h[lab, 'beacon_iqr_pct', 'all'][round(100 * (q(.75) - q(.25)) / q(.5))] += 1
            h[lab, 'beacon_median_gap_s', 'all'][round(q(.5), 1)] += 1
    dump(h, out, [[a, b, n, 0] for (a, b), n in sig.items()])


# ---------------------------------------------------------------- 封包指標
FLAG = {0x02: 'syn', 0x10: 'ack', 0x11: 'fin_ack', 0x12: 'syn_ack', 0x14: 'rst_ack',
        0x18: 'psh_ack', 0x04: 'rst', 0x05: 'rst_fin', 0x01: 'fin', 0x00: 'null', 0x29: 'xmas'}
METHODS = (b'GET ', b'POST', b'HEAD', b'FAKE', b'PUT ')

SIGS = [  # HTTP request 的特徵（一個封包內比對）
    ('hulk_uri', re.compile(rb'^GET /\?[A-Z]{3,10}=[A-Z]{3,10} HTTP/1\.1\r\n')),
    ('hulk_hdr', re.compile(rb'\r\nKeep-Alive: 1[12]\d\r\n.*\r\nConnection: close\r\n', re.S)),
    ('hulk_charset', re.compile(rb'\r\nAccept-Charset: ISO-8859-1,utf-8;q=0\.7,\*;q=0\.7\r\n')),
    ('ge_get_ctype', re.compile(rb'^GET .*\r\nContent-Type: ', re.S)),
    ('ge_get_ctype_form', re.compile(
        rb'^GET .*\r\nContent-Type: (multipart/form-data|application/x-url-encoded)\r\n', re.S)),
    ('ge_get_ctype_keepalive', re.compile(
        rb'^GET (?=.*\r\nKeep-Alive: \d)(?=.*\r\nCache-Control: )(?=.*\r\nContent-Type: )', re.S)),
    ('http_no_crlfcrlf', re.compile(rb'^(?!.*\r\n\r\n)', re.S)),
    ('slowloris_clen42', re.compile(rb'^GET .*\r\nContent-Length: 42\r\n(?!\r\n)', re.S | re.I)),
    ('slowhttptest_verb', re.compile(rb'^FAKEVERB ')),
    ('slowhttptest_ref', re.compile(rb'slowhttptest', re.I)),
    ('get10_terse', re.compile(rb'^GET / HTTP/1\.0\r\n\r\n(\r\n)?$')),
    ('loic_3crlf', re.compile(rb'^GET / HTTP/1\.0\r\n\r\n\r\n$')),
    ('ge_keepalive_num', re.compile(rb'\r\nKeep-Alive: \d+\r\n')),
    ('ge_keepalive_num_noaccept', re.compile(
        rb'^GET /\?(?=.*\r\nKeep-Alive: \d+\r\n)(?!.*\r\nAccept: )', re.S)),
    ('root_query', re.compile(rb'^GET /\?')),
    ('slowloris_ua', re.compile(rb'\.NET CLR 2\.0\.503l3')),
    ('ares_uri', re.compile(rb'^GET /api/(pop|report)\?botid=')),
    ('ua_python_requests', re.compile(rb'\r\nUser-Agent: python-requests/')),
    ('post_login', re.compile(rb'^POST [^ ]*login', re.I)),
    ('post_any', re.compile(rb'^POST ')),
    ('sqli_quote', re.compile(rb'^GET [^ ]*(%27|\')', re.I)),
    ('sqli_union', re.compile(rb'^GET [^ ]*union[+%20]+(all[+%20]+)?select', re.I)),
    ('xss_script', re.compile(rb'^GET [^ ]*(%3C|<)script', re.I)),
]


def cmd_pkt(day, out):
    tup, bend, fam, H = attack_tuples(day), benign_end(day), {}, Hist()
    sig, sigf = Counter(), defaultdict(set)
    home, add, seen, atk = ipb(HOME + '0')[:3], H.add, {}, ipb(ATK)
    for ts, fr, wire in packets(day, tmax_dev(day)):
        k, pr = pkt_key(fr)
        v = tup.get((k, pr))
        if v:
            e = lookup(v, ts)
            if not e[2]:
                continue                        # hold-out 的攻擊
            fwd = e[3]
            st, ty = e[1].split(' ')
            lab, tags = family(st, ty), ('',)
            if ty == 'Infiltration_-_Portscan':
                tags = ('', '[in]' if atk in (k[:4], k[4:8]) else '[int]')
        else:
            if ts > bend:
                continue
            if atk in (k[:4], k[4:8]):
                sig['Excluded_172.16.0.1', 'pkts'] += 1
                continue
            lab, fwd = 'Benign', True
            a, b = k[:3] == home, k[4:7] == home
            tags = ('', '[int]' if a and b else '[out]' if a else '[in]' if b else '[ext]')
        H.tick(ts)
        s, d, dp = k[:4], k[4:8], k[10:12]

        def hit(name, uniq=True):
            for t in tags:
                sig[lab, name + t] += 1
                if uniq:
                    sigf[lab, name + t].add(k)

        if pr == 17 or pr == 1:
            if fwd:
                for t in tags:
                    add(lab, ('dst_pkts_udp' if pr == 17 else 'dst_pkts_icmp') + t, d)
            continue
        if pr != 6 or len(k) != 12:
            continue
        o = 14 + (fr[14] & 15) * 4
        if len(fr) < o + 14:
            continue
        fl = fr[o + 13] & 0x3f
        name = FLAG.get(fl, 'other')
        # 14 + IP total length，避開 Ethernet padding
        pay = fr[o + (fr[o + 12] >> 4) * 4: 14 + (fr[16] << 8 | fr[17])]
        for t in tags:
            if fwd:
                add(lab, 'dst_pkts_tcp' + t, d)
                add(lab, f'dst_pkts_{name}' + t, d)
            if name == 'syn':
                add(lab, 'src_syn' + t, s)
                add(lab, 'svc_syn' + t, (s, d, dp))
                add(lab, 'dst_syn' + t, (d, dp))
                add(lab, 'pair_syn' + t, (s, d))
                if dp not in (b'\0\x50', b'\1\xbb'):
                    add(lab, 'pair_syn_not80_443' + t, (s, d))
            elif name == 'rst_ack':             # 被拒絕／被 reset 的一方
                add(lab, 'rstack_to_client' + t, d)
                if fr[o + 4:o + 8] == b'\0\0\0\0':   # seq 0：直接拒絕 SYN（port 沒開）
                    add(lab, 'rstack_seq0_to_client' + t, d)
        if name == 'syn':
            hit('syn')
            win = fr[o + 14] << 8 | fr[o + 15]
            if win == 1024:
                hit('syn_win1024')
                for t in tags:
                    add(lab, 'svc_syn_win1024' + t, (s, d))
            q = (k, fr[o + 4:o + 8], fr[18:20])
            if seen.get(k) == q:
                hit('syn_dup_same_ipid')        # 鏡像把同一個封包錄兩次
            seen[k] = q
            continue
        if fl in (0, 1, 0x29):
            hit('scan_flags_' + name)
        if not pay:
            continue
        n, h4, port = len(pay), pay[:4], dp[0] << 8 | dp[1]
        if h4 in METHODS:
            for t in tags:
                add(lab, 'svc_http_req' + t, (s, d, dp))
                add(lab, 'dst_http_req' + t, (d, dp))
                if h4 == b'POST':
                    add(lab, 'svc_http_post' + t, (s, d, dp))
            hit('http_req')
            for nm, rx in SIGS:
                if rx.search(pay):
                    hit(nm)
                    if nm in ('http_no_crlfcrlf', 'get10_terse', 'post_login', 'root_query') and wire < 1400:
                        for t in tags:
                            add(lab, 'svc_' + nm + t, (s, d, dp))
        elif port == 80 and n <= 32 and fwd:
            hit('http80_tiny')
            for t in tags:
                add(lab, 'svc_http80_tiny' + t, (s, d, dp))
        if h4 == b'530 ' and k[8:10] == b'\0\x15':
            for t in tags:
                add(lab, 'ftp_530_to_client' + t, d)
        elif h4 == b'PASS' and port == 21:
            for t in tags:
                add(lab, 'svc_ftp_pass' + t, (s, d))
        elif h4 == b'SSH-' and port == 22:
            for t in tags:
                add(lab, 'svc_ssh_banner' + t, (s, d))
            hit('ssh_banner')
            if b'paramiko' in pay or b'libssh' in pay:
                hit('ssh_banner_paramiko_libssh')
        elif pay[0] == 0x18 and pay[1:2] == b'\3' and n > 5 and pay[2] < 4:
            hit('tls_heartbeat')
            for t in tags:
                add(lab, 'tls_heartbeat' + t, k[:8])
            if (pay[3] << 8 | pay[4]) > 1000:
                hit('tls_heartbeat_rec_gt1000')
                for t in tags:
                    add(lab, 'tls_heartbeat_gt1000' + t, k[:8])
        elif n == 4 and pay[2:] == b'\0\0' and pay[1] < 4 and pay != b'\0\0\0\0':
            hit('msf_stage_len4')
            if pay == b'\x0b\1\0\0':
                hit('msf_stage_len_0b010000')
        elif pay.startswith(b'Microsoft Windows [Version'):
            hit('cmd_banner')
        if n < 400 and b'\xd9\x74\x24\xf4' in pay:
            hit('shikata_fnstenv')
    dump(H.done(), out, [[a, b, n, len(sigf.get((a, b), ()))] for (a, b), n in sig.items()])


def cmd_merge(out, *paths):
    H, S = defaultdict(Counter), Counter()
    for p in paths:
        j = json.load(open(p))
        for lab, met, w, v in j['hist']:
            for x, n in v:
                H[lab, met, w][x] += n
        for lab, name, n, f in j['sig']:
            if name.startswith('beacon'):
                S[lab, name] += n
                continue
            S[lab, 'sig_pkts:' + name] += n
            S[lab, 'sig_flows:' + name] += f
    with open(out, 'w') as f:
        print('dataset label metric window n p50 p90 p99 p99.9 max'.replace(' ', '\t'), file=f)
        for (lab, met, w), c in sorted(H.items(), key=lambda x: (x[0][1], x[0][0], str(x[0][2]).zfill(4))):
            n, v = sum(c.values()), sorted(c.items())
            qs, acc, it = [], 0, iter(v)
            x = None
            for q in (.5, .9, .99, .999):
                need = max(1, -(-n * q // 1))   # nearest-rank
                while acc < need:
                    x, m = next(it)
                    acc += m
                qs.append(x)
            print('CIC-IDS2017', lab, met, w, n, *qs, v[-1][0], sep='\t', file=f)
        # 特徵命中數：不是分布，只有 n（dev 內的封包數／5-tuple 數）
        for (lab, met), n in sorted(S.items(), key=lambda x: (x[0][1], x[0][0])):
            print('CIC-IDS2017', lab, met, 'all', n, *['-'] * 5, sep='\t', file=f)


def cmd_over(met, w, thr, *paths):
    C = defaultdict(Counter)
    for p in paths:
        for lab, m, ww, v in json.load(open(p))['hist']:
            if m.split('[')[0] == met and str(ww) == w:
                C[lab, m].update(dict(v))
    for k, c in sorted(C.items()):
        print(*k, f'{sum(n for x, n in c.items() if x >= float(thr))}/{sum(c.values())}')


if __name__ == '__main__':
    globals()['cmd_' + sys.argv[1]](*sys.argv[2:])
