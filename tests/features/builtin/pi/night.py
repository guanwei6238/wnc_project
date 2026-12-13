"""night.py — tables for the 2026-12-12 night batches (Y, Ys, Zu, Zt, V) of pi/feat_run.sh
python3 -I night.py [--rates 20000,50000] <kvl> <stats kvl>...
per exp × mode × slice: µs/packet of every workload, minus the same round's T, wnc-gw's own CPU, capacity; pair differences
(each round subtracted, then averaged); with bpfstats=1 the eBPF run time per packet; from the stats file the map memory
(memlock) and the records every output wrote in the whole sweep"""
import os, sys
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../cpu_alloc"))
from alloc import read, capacity  # noqa: E402

GROUPS = [("nine outputs", "S9", "N9", "B9"), ("firstn＋ladder", "SFL", "NFL", "BFL"), ("perpacket＋timewindow", "SPT", "NPT", "BPT")]
SINGLE = [("perpacket", "pp"), ("firstn", "fn"), ("ladder", "ld"), ("timewindow", "tw"), ("window", "wn"), ("flowend", "fl"),
          ("connend", "ce")]
ORDER = ["T"] + [w for g in GROUPS for w in g[1:]] + [p + s for _, s in SINGLE for p in "SB"]


def per_round(g, wl, pps, f=lambda r: float(r["us_per_pkt"])):
    out = {}
    for (w, rnd), rs in g.items():
        if w != wl:
            continue
        r = next((r for r in rs if int(r["pps"]) == pps and float(r["cap_loss_pct"]) <= 0.1), None)
        if r is not None:
            out[rnd] = f(r)
    return out


def avg(d):
    return sum(d.values()) / len(d) if d else float("nan")


def sub(a, b):
    return {k: a[k] - b[k] for k in a if k in b}


def fmt(d, sign=True):
    if not d:
        return "-"
    f = "{:+.2f}" if sign else "{:.2f}"
    return f"{f.format(avg(d))}（{'／'.join(f.format(v) for _, v in sorted(d.items()))}）"


def kv(path):
    for line in open(path):
        d = dict(t.split("=", 1) for t in line.split() if "=" in t)
        if d:
            yield d


def main(paths, rates):
    groups = defaultdict(lambda: defaultdict(list))
    totals = defaultdict(lambda: defaultdict(dict))
    for p in paths:
        if p.endswith("_stats.kvl"):
            for d in kv(p):
                if d.get("total") == "1":
                    totals[(d["exp"], d["mode"], d["slice"])][(d["workload"], d["round"])][d["feature"]] = d
            continue
        for r in read(p, {}):
            groups[(r["exp"], r.get("bpfstats", "0"), r["mode"], r["slice"])][(r["workload"], r["round"])].append(r)
    for key in sorted(groups, key=lambda k: (k[0], k[2] != "bridge", k[3])):
        g = groups[key]
        wls = {w for w, _ in g}
        print(f"\n### exp={key[0]} bpfstats={key[1]} {key[2]} {key[3]}\n")
        cap = lambda wl: "／".join(capacity(sorted(rs, key=lambda r: float(r["pps"])), "cap_loss_pct")
                                   for (w, _), rs in sorted(g.items()) if w == wl) or "-"
        gwus = lambda r: float(r["gw_ns"]) / float(r["pi_in"]) / 1000
        print("| workload | " + " | ".join(f"µs @{p // 1000}k" for p in rates) + " | " +
              " | ".join(f"−T @{p // 1000}k" for p in rates) + " | " +
              " | ".join(f"gw µs @{p // 1000}k" for p in rates) + " | 容量 kpps |")
        print("|---|" + "---|" * (3 * len(rates) + 1))
        order = [w for w in ORDER if w in wls] + sorted(wls - set(ORDER))
        for wl in order:
            v = [per_round(g, wl, p) for p in rates]
            d = [sub(per_round(g, wl, p), per_round(g, "T", p)) for p in rates]
            gw = [per_round(g, wl, p, gwus) for p in rates]
            print(f"| {wl} | " + " | ".join(fmt(x, False) for x in v) + " | " + " | ".join(fmt(x) for x in d) + " | " +
                  " | ".join(fmt(x, False) for x in gw) + f" | {cap(wl)} |")
        pairs = []
        for name, s, n, b in GROUPS:
            pairs += [(f"{name}: built-in − separate", b, s), (f"{name}: no-share − separate", n, s),
                      (f"{name}: built-in − no-share", b, n)]
        pairs += [(f"{name}: built-in − separate", "B" + x, "S" + x) for name, x in SINGLE]
        pairs = [p for p in pairs if p[1] in wls and p[2] in wls]
        if pairs:
            print("\n| pair | " + " | ".join(f"µs @{p // 1000}k" for p in rates) + " | " +
                  " | ".join(f"gw µs @{p // 1000}k" for p in rates) + " |")
            print("|---|" + "---|" * (2 * len(rates)))
            for name, a, b in pairs:
                print(f"| {name} | " + " | ".join(fmt(sub(per_round(g, a, p), per_round(g, b, p))) for p in rates) + " | " +
                      " | ".join(fmt(sub(per_round(g, a, p, gwus), per_round(g, b, p, gwus))) for p in rates) + " |")
        if key[1] == "1":
            ebpf = lambda r: float(r["bpf_ns"]) / float(r["pi_in"]) / 1000
            rest = lambda r: float(r["us_per_pkt"]) - ebpf(r) - gwus(r)
            print("\n| workload | " + " | ".join(f"eBPF µs @{p // 1000}k | gw µs @{p // 1000}k | rest µs @{p // 1000}k | "
                                                f"runs/packet @{p // 1000}k" for p in rates) + " |")
            print("|---|" + "---|" * (4 * len(rates)))
            for wl in order:
                cells = []
                for p in rates:
                    cells += [fmt(per_round(g, wl, p, ebpf), False), fmt(per_round(g, wl, p, gwus), False),
                              fmt(per_round(g, wl, p, rest), False),
                              fmt(per_round(g, wl, p, lambda r: float(r["bpf_runs"]) / float(r["pi_in"])), False)]
                print(f"| {wl} | " + " | ".join(cells) + " |")
            if pairs:
                print("\n| pair | " + " | ".join(f"total @{p // 1000}k | eBPF @{p // 1000}k | gw @{p // 1000}k | rest @{p // 1000}k"
                                                 for p in rates) + " |")
                print("|---|" + "---|" * (4 * len(rates)))
                for name, a, b in pairs:
                    cells = []
                    for p in rates:
                        cells += [fmt(sub(per_round(g, a, p, f), per_round(g, b, p, f)))
                                  for f in (lambda r: float(r["us_per_pkt"]), ebpf, gwus, rest)]
                    print(f"| {name} | " + " | ".join(cells) + " |")
        t = totals.get((key[0], key[2], key[3]))
        if t and key[1] == "0" or t and not any(k[:1] + k[2:] == key[:1] + key[2:] and k[1] == "0" for k in groups):
            feats = sorted({f for d in t.values() for f in d if f != "_core"})
            print("\n| workload | memlock MB | packets | " + " | ".join(feats) + " |")
            print("|---|---|---|" + "---|" * len(feats))
            for wl in order:
                rounds = sorted(r for (w, r) in t if w == wl)
                if not rounds:
                    continue
                core = [t[(wl, r)].get("_core", {}) for r in rounds]
                cell = lambda f: "／".join(t[(wl, r)].get(f, {}).get("records", "-") for r in rounds)
                print(f"| {wl} | " + "／".join(f"{int(c.get('memlock', 0)) / 1e6:.1f}" for c in core) + " | " +
                      "／".join(c.get("packets", "-") for c in core) + " | " + " | ".join(cell(f) for f in feats) + " |")


if __name__ == "__main__":
    a = sys.argv[1:]
    rates = [20000, 50000]
    if a and a[0] == "--rates":
        rates = [int(x) for x in a[1].split(",")]
        a = a[2:]
    main(a, rates)
