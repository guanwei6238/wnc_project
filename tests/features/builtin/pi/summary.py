"""summary.py — tables for pi/feat_run.sh results (copied from tests/features/incore/pi/summary.py on branch incore-features;
built-in features (B*) in place of in-core, T the only baseline) (uses read/at/capacity from tests/cpu_alloc/alloc.py)
python3 -I summary.py [--rates 20000,50000] <kvl>...
per exp × mode × slice: µs/packet of the baselines (T, I0, M0, C3), each feature separate and in-core minus the same round's T
and I0 (each round subtracted, then averaged), in-core minus separate, E3 (FlCe, IFlCe), wnc-gw's own CPU (gw_ns), capacity,
and with bpfstats=1 the eBPF run time per packet (bpf_ns / pi_in) and per run of the core program"""
import os, sys
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../cpu_alloc"))
from alloc import read, at, capacity  # noqa: E402

BASE = ["T"]
PAIRS = [("firstn＋ladder", "SFL", "BFL"), ("perpacket＋timewindow", "SPT", "BPT"), ("nine outputs", "S9", "B9")]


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


def main(paths, rates):
    groups = defaultdict(lambda: defaultdict(list))
    for p in paths:
        for r in read(p, {}):
            groups[(r["exp"], r.get("bpfstats", "0"), r["mode"], r["slice"])][(r["workload"], r["round"])].append(r)
    for key in sorted(groups, key=lambda k: (k[0], k[2] != "bridge", k[3] != "C17_Benign")):
        g = groups[key]
        wls = {w for w, _ in g}
        print(f"\n### exp={key[0]} bpfstats={key[1]} {key[2]} {key[3]}\n")
        cap = lambda wl: "／".join(capacity(sorted(rs, key=lambda r: float(r["pps"])), "cap_loss_pct")
                                   for (w, _), rs in sorted(g.items()) if w == wl) or "-"
        print("| workload | " + " | ".join(f"µs @{p // 1000}k" for p in rates) + " | " +
              " | ".join(f"−T @{p // 1000}k" for p in rates) + " | gw µs/pkt @" + f"{rates[0] // 1000}k | 容量 kpps |")
        print("|---|" + "---|" * (2 * len(rates) + 2))
        order = [w for w in BASE if w in wls] + [w for _, s, i in PAIRS for w in (s, i) if w in wls]
        for wl in order:
            v = [per_round(g, wl, p) for p in rates]
            d = [sub(per_round(g, wl, p), per_round(g, "T", p)) for p in rates]
            gw = per_round(g, wl, rates[0], lambda r: float(r["gw_ns"]) / float(r["pi_in"]) / 1000)
            print(f"| {wl} | " + " | ".join(fmt(x, False) for x in v) + " | " + " | ".join(fmt(x) for x in d) +
                  f" | {fmt(gw, False)} | {cap(wl)} |")
        print("\n| feature | " + " | ".join(f"separate −T @{p // 1000}k | in-core −T @{p // 1000}k | in-core −I0 @{p // 1000}k | "
                                           f"in-core − separate @{p // 1000}k" for p in rates) + " |")
        print("|---|" + "---|" * (4 * len(rates)))
        for name, s, i in PAIRS:
            if s not in wls and i not in wls:
                continue
            cells = []
            for p in rates:
                t, i0 = per_round(g, "T", p), per_round(g, "I0", p)
                vs, vi = per_round(g, s, p), per_round(g, i, p)
                cells += [fmt(sub(vs, t)), fmt(sub(vi, t)), fmt(sub(vi, i0)), fmt(sub(vi, vs))]
            print(f"| {name} | " + " | ".join(cells) + " |")
        if key[1] == "1":
            print("\n| workload | " + " | ".join(f"eBPF ns/packet @{p // 1000}k | core ns/run @{p // 1000}k | runs/packet @{p // 1000}k"
                                                for p in rates) + " |")
            print("|---|" + "---|" * (3 * len(rates)))
            for wl in order:
                cells = []
                for p in rates:
                    cells.append(fmt(per_round(g, wl, p, lambda r: float(r["bpf_ns"]) / float(r["pi_in"])), False))
                    cells.append(fmt(per_round(g, wl, p, lambda r: float(r["bpf_core_ns"]) / max(float(r["bpf_core_runs"]), 1)), False))
                    cells.append(fmt(per_round(g, wl, p, lambda r: float(r["bpf_runs"]) / float(r["pi_in"])), False))
                print(f"| {wl} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    a = sys.argv[1:]
    rates = [20000, 50000]
    if a and a[0] == "--rates":
        rates = [int(x) for x in a[1].split(",")]
        a = a[2:]
    main(a, rates)
