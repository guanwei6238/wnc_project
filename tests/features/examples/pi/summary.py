"""summary.py — tables for feat_run.sh results (uses read/at/capacity from tests/cpu_alloc/alloc.py)
python3 -I summary.py <kvl> [stats kvl]
per mode × slice: T's µs/packet, (T + feature) − T at 20k and 50k (each round subtracted, then averaged),
share of one core at 20 kpps (Δ20 × 20,000 / 1e6), the two-point split (Δ(r) = F / r + p), capacity per round,
and from the stats file: records written and the loss counters of the last sweep's output"""
import os, sys
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../cpu_alloc"))
from alloc import read, at, capacity  # noqa: E402

WLS = ["Pp", "Fn", "Ld", "Tw", "Wn", "Fl", "Ce"]
NAMES = {"Pp": "perpacket", "Fn": "firstn", "Ld": "ladder", "Tw": "timewindow", "Wn": "window", "Fl": "flowend", "Ce": "connend"}


def rho(g, wl, pps):
    """packets per second of the whole snapshot window (pi_in / dt_s), averaged over rounds"""
    v = [float(r["pi_in"]) / float(r["dt_s"]) for (w, _), rs in g.items() if w == wl for r in rs
         if int(r["pps"]) == pps and float(r["cap_loss_pct"]) <= 0.1]
    return sum(v) / len(v) if v else None


def per_round(g, wl, pps):
    return {rnd: float(x) for (w, rnd), rs in g.items() if w == wl for x in [at(rs, pps, "us_per_pkt")] if x != "-"}


def main(path, stats):
    groups = defaultdict(lambda: defaultdict(list))
    for r in read(path, {}):
        groups[(r["mode"], r["slice"])][(r["workload"], r["round"])].append(r)
    for key in sorted(groups, key=lambda k: (k[0] != "bridge", k[1] != "C17_Benign")):
        g = groups[key]
        print(f"\n### {key[0]} {key[1]}\n")
        t20, t50 = per_round(g, "T", 20000), per_round(g, "T", 50000)
        cap = lambda wl: "／".join(capacity(sorted(rs, key=lambda r: float(r["pps"])), "cap_loss_pct")
                                   for (w, _), rs in sorted(g.items()) if w == wl) or "-"
        avg = lambda d: sum(d.values()) / len(d) if d else float("nan")
        print(f"T：20k {avg(t20):.2f}（{'／'.join(f'{v:.2f}' for _, v in sorted(t20.items()))}）、"
              f"50k {avg(t50):.2f}（{'／'.join(f'{v:.2f}' for _, v in sorted(t50.items()))}） µs／packet；容量 {cap('T')} kpps\n")
        print("| feature | +µs @20k | +µs @50k | 20 kpps 時一顆 core 的 % | 每秒固定（秒／秒） | 每個 packet（µs） | 同左，用 pi_in／dt 當速率 | 容量 kpps |")
        print("|---|---|---|---|---|---|---|---|")
        for wl in WLS:
            if not any(w == wl for w, _ in g):
                continue
            x20, x50 = per_round(g, wl, 20000), per_round(g, wl, 50000)
            d20 = {k: x20[k] - t20[k] for k in x20 if k in t20}
            d50 = {k: x50[k] - t50[k] for k in x50 if k in t50}
            fmt = lambda d: f"{avg(d):+.2f}（{'／'.join(f'{v:+.2f}' for _, v in sorted(d.items()))}）" if d else "-"
            if d20 and d50:
                a20, a50 = avg(d20), avg(d50)
                fixed = (a20 - a50) / (1 / 20000 - 1 / 50000) / 1e6  # seconds of CPU per second
                pp = a50 - fixed * 1e6 / 50000
                split = (f"{fixed:.3f}", f"{pp:.2f}")
                r20, r50 = rho(g, wl, 20000), rho(g, wl, 50000)
                f2 = (a20 - a50) / (1 / r20 - 1 / r50) / 1e6
                split += (f"{f2:.3f}／{a50 - f2 * 1e6 / r50:.2f}",)
            else:
                split = ("-", "-", "-")
            core = f"{avg(d20) * 2:.1f}%" if d20 else "-"
            print(f"| {NAMES[wl]} | {fmt(d20)} | {fmt(d50)} | {core} | {split[0]} | {split[1]} | {split[2]} | {cap(wl)} |")
    if stats and os.path.exists(stats):
        print("\n### 輸出與遺失（每次掃描結束時）\n")
        print("| mode | slice | round | feature | output | lines | rotated | last drops | last seq | seq kept／missing／dup | tw insert fail |")
        print("|---|---|---|---|---|---|---|---|---|---|---|")
        for line in open(stats):
            r = dict(p.split("=", 1) for p in line.split())
            print(f"| {r['mode']} | {r['slice']} | {r['round']} | {NAMES.get(r['workload'], r['workload'])} | {r['name']} | {r['lines']} | "
                  f"{r['rotated']} | {r.get('last_drops', '-')} | {r.get('last_seq', '-')} | "
                  f"{r.get('seq_kept', '-')}／{r.get('seq_missing', '-')}／{r.get('seq_dup', '-')} | {r.get('tw_insert_fail', '-')} |")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
