"""spec_batch.py <kvl> [--all]: batch SPa/SPu (feature specs, DECISIONS.md §26): per mode, slice and rate, the whole-Pi
CPU per packet of T (no feature), B3 (perpacket+firstn+timewindow built in) and P3 (the same as specs, run by the
spec interpreter), two rounds each, and P3 - B3, B3 - T. Points that lose more than 0.1% (cap_loss) are left out
unless --all; capacity is the highest rate each round kept within 0.1%."""
import collections
import sys

paths = [a for a in sys.argv[1:] if not a.startswith("--")]
keep_all = "--all" in sys.argv
rows = []
for line in open(paths[0]):
    d = dict(kv.split("=", 1) for kv in line.split() if "=" in kv)
    if d:
        rows.append(d)
by = collections.defaultdict(dict)
cap = collections.defaultdict(lambda: collections.defaultdict(int))
for r in rows:
    ok = float(r["cap_loss_pct"]) <= 0.1
    k = (r["mode"], r["slice"], r["workload"], r["round"])
    if ok:
        cap[k[:3]][r["round"]] = max(cap[k[:3]][r["round"]], int(r["pps"]))
    if ok or keep_all:
        by[(r["mode"], r["slice"], int(r["pps"]))].setdefault(r["workload"], {})[r["round"]] = float(r["us_per_pkt"])


def fmt(vals):
    if not vals:
        return "-"
    return f"{sum(vals) / len(vals):.2f}（{'／'.join(f'{v:.2f}' for v in vals)}）"


def diff(a, b):
    rounds = sorted(set(a) & set(b))
    return [a[r] - b[r] for r in rounds]


for mode, sl in sorted({(m, s) for m, s, _ in by}):
    print(f"\n### {mode} {sl}\n")
    print("| kpps | T | B3 | P3 | B3 − T | P3 − B3 |")
    print("|---|---|---|---|---|---|")
    for pps in sorted(p for m, s, p in by if (m, s) == (mode, sl)):
        w = by[(mode, sl, pps)]
        t, b, p = w.get("T", {}), w.get("B3", {}), w.get("P3", {})
        print(f"| {pps // 1000} | {fmt(list(t.values()))} | {fmt(list(b.values()))} | {fmt(list(p.values()))} | {fmt(diff(b, t))} | {fmt(diff(p, b))} |")
    caps = " ".join(f"{wl} {'／'.join(str(cap[(mode, sl, wl)][r] // 1000) for r in sorted(cap[(mode, sl, wl)]))}" for wl in ("T", "B3", "P3"))
    print(f"\ncapacity (kpps, ≤ 0.1%): {caps}")
