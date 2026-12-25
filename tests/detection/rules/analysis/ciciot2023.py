#!/usr/bin/env python3
"""CICIoT2023 dev 部分的指標分布（定義見 METHOD.md，結果說明見 ciciot2023.md）。

直接串流讀 NAS 上的 pcap，不複製；沒有 flow 標籤，攻擊流量用攻擊者的 MAC（Raspberry Pi，
OUI dc:a6:32 與 e4:5f:01）加上每種攻擊的協定／port／受害者挑出來。只用標準函式庫。

  ciciot2023.py scan <label>...   掃描，每個 label 存一份直方圖到 $WORK（預設 ./work）
  ciciot2023.py report            合併直方圖，寫出 ciciot2023.tsv
  ciciot2023.py segments <file>   列出一個 pcap 的錄製段落（LIMIT 由它算出）
  ciciot2023.py list              列出全部 label
"""
import json
import os
import re
import struct
import sys
from collections import Counter, defaultdict, deque

DATA = os.environ.get("CICIOT", "/mnt/nas/dataset/ciciot2023")
WORK = os.environ.get("WORK", "work")
PI = (b"\xdc\xa6\x32", b"\xe4\x5f\x01")  # Raspberry Pi 的兩個 OUI
WINDOWS = (1, 10, 60)
LAN = b"\xc0\xa8\x89"  # 192.168.137.0/24

# 只有一個檔的攻擊：實際錄製時間（扣掉 120 秒以上的空檔）前一半的結束時間（epoch）
LIMIT = {
    "Backdoor_Malware": 1676298090, "BrowserHijacking": 1668458250, "CommandInjection": 1676387550,
    "SqlInjection": 1664818170, "Uploading_Attack": 1676393940, "XSS": 1676391119,
    "DictionaryBruteForce": 1666013759, "Recon-PingSweep": 1664470800, "Recon-PortScan": 1664286539,
    "Recon-HostDiscovery": 1668475628, "Recon-OSScan": 1664374139, "VulnerabilityScan": 1664857348,
    "DNS_Spoofing": 1668607775, "DDoS-HTTP_Flood": 1667835038, "DDoS-SlowLoris": 1667504970,
}
FILES = {"DDoS-HTTP_Flood": ["DDoS-HTTP_Flood-.pcap"],
         "Benign": ["BenignTraffic.pcap", "../pcap/Benign_Final/BenignTraffic1.pcap"]}
# 多檔的攻擊只讀第一個檔的開頭（MB）
HEAD_MB = {"MITM-ArpSpoofing": 500, "DoS-HTTP_Flood": 300}

# flood 類：第一段錄製的受害者
VICTIM = {
    "DDoS-ACK_Fragmentation": 120, "DDoS-ICMP_Flood": 254, "DDoS-ICMP_Fragmentation": 100,
    "DDoS-PSHACK_Flood": 233, "DDoS-RSTFINFlood": 5, "DDoS-SYN_Flood": 30, "DDoS-SynonymousIP_Flood": 247,
    "DDoS-TCP_Flood": 123, "DDoS-UDP_Flood": 30, "DDoS-UDP_Fragmentation": 79, "DoS-SYN_Flood": 187,
    "DoS-TCP_Flood": 199, "DoS-UDP_Flood": 235, "Mirai-greeth_flood": 254, "Mirai-greip_flood": 123,
    "Mirai-udpplain": 254,
}
PROTO = {"ICMP": 1, "UDP": 17, "udp": 17, "gre": 47}
# 其他：(攻擊端 IP 末碼或 None＝任何 Pi, 目的 port)
SERVICE = {
    "DDoS-HTTP_Flood": (None, 80), "DoS-HTTP_Flood": ((66,), 80), "DDoS-SlowLoris": (None, 80),
    "SqlInjection": ((178,), 80), "CommandInjection": ((147,), 80), "Backdoor_Malware": ((147,), 80),
    "Uploading_Attack": ((147,), 80), "XSS": ((147,), 80), "DictionaryBruteForce": ((65, 225), 22),
    "BrowserHijacking": ((194, 184), 3000),  # 受害瀏覽器連到 BeEF
}
# nmap 主機；第二個值是它平常就在 ping 的設備（背景，不算）
SCAN = {"Recon-PortScan": (178, 154), "Recon-OSScan": (178, 154), "VulnerabilityScan": (178, 154),
        "Recon-PingSweep": (178, 154), "Recon-HostDiscovery": (35, 182)}
LABELS = ["Benign"] + sorted(list(VICTIM) + list(SERVICE) + list(SCAN) + ["DNS_Spoofing", "MITM-ArpSpoofing"])

HTTP_RE = {
    "sqlmap_ua": re.compile(rb"User-Agent: sqlmap", re.I),
    "sqli": re.compile(rb"^(?:GET|POST) [^\r]*(?:union(?:%20|\+|/\*)+(?:all(?:%20|\+)+)?select|%27(?:%20|\+)+or(?:%20|\+))", re.I),
    "script_in_uri": re.compile(rb"^(?:GET|POST) [^\r]*(?:<|%3c)script", re.I),
    "etc_passwd": re.compile(rb"etc(?:/|%2f)passwd", re.I),
    "cmd_separator": re.compile(rb"=[^&\r\n ]*(?:%3b|%26|%7c)(?:\+|%20)*(?:ls|cat|whoami|id|ifconfig|uname|rm|touch|mkdir|top|echo)\b", re.I),
    "php_upload": re.compile(rb'filename="[^"]+\.php"', re.I),
    "beef": re.compile(rb"BEEFHOOK="),
}


def is_attack(label, b, o, pr):
    """b 是從 Pi MAC 送出的 IPv4 封包；是不是這種攻擊送往受害者的封包。"""
    s, d = b[26:30], b[30:34]
    if label in VICTIM:
        want = next((v for k, v in PROTO.items() if k in label), 6)
        return d[:3] == LAN and d[3] == VICTIM[label] and pr == want
    if label in SERVICE:
        who, port = SERVICE[label]
        return d[:3] == LAN and pr == 6 and (b[o + 2] << 8 | b[o + 3]) == port and (who is None or s[3] in who)
    if label in SCAN:
        me, ping = SCAN[label]
        if s[:3] != LAN or s[3] != me or d[:3] != LAN:
            return False
        if pr == 6:  # Chromecast 控制連線（8009）是背景
            return not ((b[o + 2] << 8 | b[o + 3]) == 8009 and b[o + 13] & 0x10)
        return pr == 17 or (pr == 1 and b[o] == 8 and d[3] != ping)
    if label == "DNS_Spoofing":
        return pr == 17 and (b[o] << 8 | b[o + 1]) == 53
    return False


class Windows:
    """依時間順序收 (metric, key) 的次數或不同值，窗結束時把值記進直方圖。"""

    def __init__(self, hist):
        self.hist, self.cur, self.cnt, self.sets = hist, [None] * 3, [Counter() for _ in WINDOWS], [defaultdict(set) for _ in WINDOWS]

    def advance(self, sec):
        for i, w in enumerate(WINDOWS):
            if self.cur[i] is None:
                self.cur[i] = sec // w
            elif sec // w > self.cur[i]:
                self.flush(i)
                self.cur[i] = sec // w

    def flush(self, i):
        c = self.cnt[i]
        if i < 2:
            self.cnt[i + 1].update(c)
            for k, v in self.sets[i].items():
                self.sets[i + 1][k] |= v
        w = WINDOWS[i]
        h = self.hist
        for (m, k), v in c.items():
            h[m, w][v] += 1
            if m == "src_unanswered_cnt":
                n = c["src_new_flows[tcp]", k]
                if n >= 5:
                    h["src_unanswered_pct(>=5 flows)", w][100 * v // n] += 1
        for (m, k), v in self.sets[i].items():
            h[m, w][len(v)] += 1
        self.cnt[i], self.sets[i] = Counter(), defaultdict(set)

    def close(self):
        for i in range(3):
            self.flush(i)


class Side:
    """一群封包（攻擊或背景）的全部指標。"""

    def __init__(self):
        self.hist = defaultdict(Counter)
        self.pk, self.fw = Windows(self.hist), Windows(self.hist)
        self.flows, self.pend, self.sec = {}, deque(), None
        self.sig, self.info, self.npk = Counter(), Counter(), 0

    def tick(self, s):
        """每換一秒呼叫一次；flow 指標延後 5 秒結算，才知道 SYN 有沒有回應。"""
        self.sec = s
        self.pk.advance(s)
        while self.pend and self.pend[0][0] <= s - 5:
            self.settle(self.pend.popleft())
        if s % 60 == 0 or len(self.flows) > 2_000_000:
            self.flows = {k: f for k, f in self.flows.items() if s - f[0] < (600 if f[1] else 60)}

    def settle(self, rec):
        t, src, dst, dp, pr, f = rec
        self.fw.advance(t)
        c, n = self.fw.cnt[0], self.fw.sets[0]
        p = {6: "tcp", 17: "udp", 1: "icmp"}.get(pr, "other")
        c["src_new_flows[%s]" % p, src] += 1
        if pr in (6, 17):
            c["svc_flows[%s]" % p, (src, dst, dp)] += 1
            c["dst_flows[%s]" % p, (dst, dp)] += 1
            n["src_ports[%s]" % p, (src, dst)].add(dp)
            n["src_hosts[%s]" % p, (src, dp)].add(dst)
        elif pr == 1:
            n["src_hosts[icmp]", src].add(dst)
        if pr == 6 and not f[1]:
            c["src_unanswered_cnt", src] += 1
        if pr == 6 and f[3]:
            c["src_refused_cnt", src] += 1

    def flow(self, s, src, dst, sp, dp, pr, fl):
        fwd = (pr, src, sp, dst, dp)
        rev = (pr, dst, dp, src, sp)
        f = self.flows.get(rev)
        if f is not None and s - f[0] <= 600 and not (pr == 6 and fl & 0x12 == 2):
            f[0], f[1] = s, True            # 有回應
            if fl & 4:
                f[2] = True
                if not f[4]:
                    f[3] = True             # 第一個回應就是 RST：port 沒開
            f[4] = True
            return
        f = self.flows.get(fwd)
        new = f is None or s - f[0] > (600 if f[1] else 60)
        if pr == 6:
            syn = fl & 0x12 == 2
            if not new and syn and f[2]:
                new = True                  # 舊連線已 RST／FIN，port 重用
            if new and not syn:
                return                      # 只算從 SYN 開始的 TCP flow
        if new:
            f = [s, False, False, False, False]
            self.flows[fwd] = f
            self.pend.append((s, src, dst, dp, pr, f))
        f[0] = s
        if fl & 5:
            f[2] = True

    def packet(self, s, b, o, pr, tl, frag, attack):
        if s != self.sec:
            self.tick(s)
        self.npk += 1
        src, dst = b[26:30], b[30:34]
        off = frag & 0x1FFF
        cl = []
        if frag & 0x3FFF:
            cl.append("frag")
        if off:
            d = tl - (o - 14)
            sig = "later-fragment"
        elif pr == 6:
            if len(b) < o + 20:
                return
            sp, dp, _, ack, hl, fl, win = struct.unpack_from(">HHIIBBH", b, o)
            hl = (hl >> 4) * 4
            d = tl - (o - 14) - hl
            f6 = fl & 0x3F
            cl.append("tcp")
            if f6 == 2:
                cl.append("tcp_syn")
                if hl == 20:
                    cl.append("tcp_syn_noopt")
                elif hl == 24 and win == 1024:
                    cl.append("tcp_syn_nmap(win1024,mss_only)")
            elif f6 == 0:
                cl.append("tcp_null")
            elif f6 == 0x10:
                cl.append("tcp_ack")
            elif f6 == 5:
                cl.append("tcp_rst_fin")
            elif f6 == 0x18:
                cl.append("tcp_psh_ack" if d > 0 else "tcp_psh_ack_d0")
            elif f6 & 0x29 == 0x29:
                cl.append("tcp_xmas_like(FIN+PSH+URG)")
            if f6 & 4:
                cl.append("tcp_rst_any")
            if win == 512 and hl == 20:
                cl.append("tcp_win512_noopt")
            sig = "flags=%02x win=%s hdr=%d dsize=%s" % (f6, win if win in (0, 512, 1024) else "*", hl, d if d < 1460 else ">=1460")
            self.flow(s, src, dst, sp, dp, pr, fl)
            if d > 0:
                if dp in (80, 8080, 3000):
                    p = b[o + hl:o + hl + d]
                    if p[:4] in (b"GET ", b"POST", b"HEAD"):
                        cl.append("http_req_pkt")
                    if p[:5] == b"X-a: ":
                        cl.append("slowloris_X-a")
                    elif d <= 21 and p[:5] == b"GET /":
                        cl.append("http_req_le21")
                    for k, r in HTTP_RE.items():
                        if r.search(p):
                            self.info["http:" + k] += 1
                elif dp == 22 and b[o + hl:o + hl + 4] == b"SSH-":
                    cl.append("ssh_banner")
        elif pr == 17:
            sp, dp, ul = struct.unpack_from(">HHH", b, o)
            d = ul - 8
            cl.append("udp")
            if d <= 8 and not frag & 0x2000:
                cl.append("udp_d%d" % d if d in (0, 8) else "udp_d1-7")
            elif d == 512:
                cl.append("udp_d512")
            sig = "udp dsize=%d mf=%d" % (d, frag >> 13 & 1)
            self.flow(s, src, dst, sp, dp, pr, 0)
            if sp == 53 and b[o + 14:o + 16] != b"\0\0":
                self.info["dns:response_with_answer"] += 1
                if re.search(rb"\xc0.\0\x01\0\x01....\0\x04(?:\xc0\xa8|\x0a|\xac[\x10-\x1f])", b[o + 20:], re.S):
                    cl.append("dns_private_A")
                    if b"\0\x01\0\x01\0\0\x0e\x10\0\x04\xc0\xa8" in b:
                        cl.append("dns_private_A_ttl3600")
        elif pr == 1:
            d = tl - (o - 14) - 8
            sig = "icmp type=%d code=%d dsize=%d mf=%d" % (b[o], b[o + 1], d, frag >> 13 & 1)
            cl.append("icmp")
            if b[o] == 8:
                cl.append("icmp_echo")
                if d == 0:
                    cl.append("icmp_echo_d0")
                self.flow(s, src, dst, 0, 0, pr, 0)
            elif b[o] == 0:
                self.flow(s, src, dst, 0, 0, pr, 0)
        else:
            d = tl - (o - 14)
            sig = "proto=%d len=%d head=%s" % (pr, d, b[o:o + 4].hex())
            cl.append("gre" if pr == 47 else "ipproto%d" % pr)
        if src == dst:
            cl.append("land")
        c = self.pk.cnt[0]
        for k in cl:
            c["dst_pkts[%s]" % k, dst] += 1
            c["src_pkts[%s]" % k, src] += 1
        if attack:
            self.sig[sig] += 1

    def arp(self, s, b, claims):
        """同一個 IP 被兩個 MAC 宣告＝ARP spoofing 的跡象。"""
        if s != self.sec:
            self.tick(s)
        c = self.pk.cnt[0]
        if b[21] == 1:
            self.pk.sets[0]["arp_who_has_targets", b[22:28]].add(b[38:42])
        elif b[21] == 2:
            c["arp_reply", b[22:28]] += 1
            claims[b[28:32]][b[22:28].hex()] += 1

    def close(self):
        while self.pend:
            self.settle(self.pend.popleft())
        self.pk.close()
        self.fw.close()
        return {"hist": {"%s|%d" % k: dict(v) for k, v in self.hist.items()}, "sig": self.sig.most_common(12),
                "info": dict(self.info), "packets": self.npk}


def records(path, limit, mb):
    left = mb << 20
    with open(path, "rb", 1 << 22) as f:
        assert f.read(24)[:4] == b"\xd4\xc3\xb2\xa1", path
        while left > 0:
            h = f.read(16)
            if len(h) < 16:
                return
            s, _, cl, _ = struct.unpack("<IIII", h)
            if s >= limit:
                return
            left -= cl + 16
            yield s, f.read(cl)


def scan(label):
    att, bg = Side(), Side()
    claims = defaultdict(Counter)
    first = last = None
    benign = label == "Benign"
    limit = LIMIT.get(label, 1 << 40)
    mb = 1 << 20 if benign or label in LIMIT else HEAD_MB.get(label, 150)
    for name in FILES.get(label, [label + ".pcap"]):
        for s, b in records(os.path.join(DATA, "pcap_sample", name), limit, mb):
            first = first or s
            last = s
            et = b[12:14]
            pi = b[6:9] in PI
            if et == b"\x08\x06":
                (att if pi and not benign else bg).arp(s, b, claims)
                continue
            if et != b"\x08\x00" or len(b) < 38:
                continue
            o = 14 + (b[14] & 15) * 4
            pr, tl, frag = b[23], b[16] << 8 | b[17], b[20] << 8 | b[21]
            if benign or not (pi or b[:3] in PI):
                bg.packet(s, b, o, pr, tl, frag, False)
            elif frag & 0x1FFF == 0 and pi and is_attack(label, b, o, pr) or \
                    frag & 0x1FFF and pi and label in VICTIM and b[33] == VICTIM[label]:
                att.packet(s, b, o, pr, tl, frag, True)
            elif pr == 6 and b[30:33] == LAN and len(b) >= o + 20:
                # 受害者回給攻擊者的封包：只用來判斷 SYN 有沒有回應
                k = (6, b[30:34], b[o + 2] << 8 | b[o + 3], b[26:30], b[o] << 8 | b[o + 1])
                if k in att.flows:
                    att.flow(s, b[26:30], b[30:34], k[4], k[2], 6, b[o + 13])
    out = {"label": label, "first": first, "last": last, "background": bg.close(), "attack": att.close(),
           "arp_claims": {".".join(map(str, k)): dict(v) for k, v in claims.items() if len(v) > 1}}
    os.makedirs(WORK, exist_ok=True)
    with open(os.path.join(WORK, label + ".json"), "w") as f:
        json.dump(out, f)
    print(label, last - first, "s, background", out["background"]["packets"], "attack", out["attack"]["packets"], flush=True)


def quantiles(h):
    n = sum(h.values())
    ks = sorted(h)
    out, acc, i = [], h[ks[0]], 0
    for q in (0.5, 0.9, 0.99, 0.999):
        while acc < q * n:
            i += 1
            acc += h[ks[i]]
        out.append(ks[i])
    return [n] + out + [ks[-1]]


def report():
    rows, back = [], defaultdict(Counter)
    for label in LABELS:
        d = json.load(open(os.path.join(WORK, label + ".json")))
        for k, h in d["background" if label == "Benign" else "attack"]["hist"].items():
            rows.append((label, k, {int(a): b for a, b in h.items()}))
        if label != "Benign":
            for k, h in d["background"]["hist"].items():
                back[k].update({int(a): b for a, b in h.items()})
    rows += [("Background(attack files)", k, h) for k, h in back.items()]
    order = {l: i for i, l in enumerate(["Benign", "Background(attack files)"] + LABELS[1:])}
    rows.sort(key=lambda r: (order[r[0]], r[1].split("|")[0], int(r[1].split("|")[1])))
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ciciot2023.tsv")
    with open(path, "w") as f:
        f.write("dataset\tlabel\tmetric\twindow\tn\tp50\tp90\tp99\tp99.9\tmax\n")
        for label, k, h in rows:
            if any(h):
                m, w = k.split("|")
                f.write("\t".join(map(str, ["ciciot2023", label, m, w] + quantiles(h))) + "\n")
    print(path)


def segments(path):
    segs, p = [], None
    for s, b in records(path, 1 << 40, 1 << 20):
        if p is None or s - p > 120:
            segs.append([s, s, 0])
        p = segs[-1][1] = s
        segs[-1][2] += 1
    half = sum(b - a for a, b, _ in segs) / 2
    for a, b, n in segs:
        print(a, b - a, "s", n, "packets", "<- half at %d" % (a + half) if 0 < half <= b - a else "")
        half -= b - a


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "scan":
        for x in sys.argv[2:]:
            scan(x)
    elif cmd == "report":
        report()
    elif cmd == "segments":
        segments(sys.argv[2])
    elif cmd == "list":
        print("\n".join(LABELS))
    else:
        sys.exit(__doc__)
