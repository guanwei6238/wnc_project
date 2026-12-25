"""Compares what the ladder, window and flowend specs gave with the hand-written programs' output, field by field.

usage: python3 -I hand_compare.py <feature_align dir> <hand.sh's out dir>
"""
import json, math, struct, sys
from collections import Counter, defaultdict
from pathlib import Path

DATA, OUT = map(Path, sys.argv[1:3])
U64 = 1 << 64
failed = False


def lines(p):
    with open(p) as f:
        return [json.loads(l) for l in f]


def signed(v):
    return v - U64 if v >> 63 else v


def report(name, same, total, notes, bad, examples):
    global failed
    failed |= bad > 0 or total == 0
    print(f"{name}: {same} of {total} records the same{notes}, {bad} differ otherwise")
    for e in examples[:3]:
        print(f"  {e}")


# --- window: every record in order, then the window left open; the hand-written one's proto_mode is not in the spec.
def window():
    # Those outputs are of 21 November: wnc-gw computed std and var (in user space) a rounding step differently then.
    derived = {d["name"] for d in json.loads((OUT / "in/window.json").read_text())["derived"]}
    equal = lambda f, a, b: a == b or f in derived and None not in (a, b) and math.isclose(a, b, rel_tol=1e-9, abs_tol=1e-6)
    total = 0
    for ref in sorted(DATA.glob("window/out/*/*.ring.jsonl")):
        case, piece = ref.parent.name, ref.name.removesuffix(".ring.jsonl")
        got = lines(next(OUT.glob(f"window.{case}.{piece}.window*.jsonl")))
        want = lines(ref) + [r for r in lines(ref.with_name(f"{piece}.partial.jsonl")) if r["packets"]]
        skip = {"ts_ms", "feature", "proto_mode", "index"}
        fields = [k for k in want[0] if k not in skip]
        diffs = []
        for i, (w, g) in enumerate(zip(want, got)):
            g["iat_sum"] = signed(g["iat_sum"])
            diffs += [(i, f, w[f], g[f]) for f in fields if not equal(f, w[f], g[f])]
        # A pcap that ends on a full window leaves the spec's record reset (not printed) and the array at 0 packets.
        bad = len({d[0] for d in diffs}) + abs(len(want) - len(got))
        report(f"window {case} {piece} ({len(fields)} fields)", len(want) - bad, len(want), "", bad,
               [f"record {i}, {f}: by hand {w}, spec {g}" for i, f, w, g in diffs] + ([f"{len(want)} records by hand, {len(got)} from the spec"] if len(want) != len(got) else []))
        total += len(want)
    print(f"window: {total} windows")


def packets(path):
    with open(path, "rb") as f:
        head = f.read(24)
        e = "<" if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        unit = 1 if head[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1000
        while len(h := f.read(16)) == 16:
            s, frac, n, _ = struct.unpack(e + "IIII", h)
            yield s * 10**9 + frac * unit, f.read(n)


def smallest_gaps(path):
    """The smallest gap (u64) of each flow at each power of two, from the pcap: the hand-written program has no pcap times."""
    flows, out = {}, []
    for t, b in packets(path):
        if b[12:14] != b"\x08\x00" or len(b) < 34 or b[14] >> 4 != 4 or b[23] not in (6, 17) or (b[20] & 0x1F or b[21]):
            continue
        l4 = 14 + (b[14] & 15) * 4
        if l4 < 34 or len(b) < l4 + 4:
            continue
        ends = sorted([(b[26:30], b[l4 : l4 + 2]), (b[30:34], b[l4 + 2 : l4 + 4])])
        k = (*ends, b[23])
        f = flows.get(k)
        if f is None:
            if len(flows) < 65536:
                flows[k] = [1, t, U64 - 1]
            continue
        f[0] += 1
        f[2] = min(f[2], (t - f[1]) % U64)
        f[1] = t
        if f[0] & (f[0] - 1) == 0:
            out.append(f[2])
    return out


# --- ladder: every snapshot in order. The spec has the first packet's direction, the hand-written one the smaller
# address first; ipd_min_ns is checked against the pcap itself.
def ladder():
    bins = [48, 80, 96, 112, 128, 144, 160, 176]
    ip = lambda a: tuple(map(int, a.split(".")))
    for name, pcap in (("ids2017_wed", DATA / "flowend/pcap/ids2017_wed.pcap"), ("portscan", DATA / "timewindow/replay.C17_Portscan.pcap")):
        want, all_got = lines(OUT / f"{name}.hand_ladder.jsonl"), lines(OUT / f"{name}.ladder.jsonl")
        got = [r for r in all_got if r["reason"]]
        gaps = smallest_gaps(pcap)
        flat = lambda r, a, b, binned: (*sorted([(ip(r[a]), r[a.replace("addr", "port") if "_" in a else "sport"]), (ip(r[b]), r[b.replace("addr", "port") if "_" in b else "dport"])]),
                                        r["proto"], r["pkts"], r["sum"], r["sumsq"], r["size_max"], r["size_min"], *binned, r["size_mean"], r["size_var"])
        w = [(*flat(r, "a_addr", "b_addr", r["bins"]), g) for r, g in zip(want, gaps)]
        g = [(*flat(r, "saddr", "daddr", [r[f"bin_{n}"] for n in bins]), r["ipd_min_ns"]) for r in got]
        diffs = [i for i, (a, b) in enumerate(zip(w, g)) if a != b]
        bad = len(diffs) + abs(len(want) - len(got)) + abs(len(want) - len(gaps))
        report(f"ladder {name}", len(want) - len(diffs), len(want), f" ({len(all_got) - len(got)} flows still open)", bad,
               [f"record {i}: by hand {w[i]}, spec {g[i]}" for i in diffs] + ([f"{len(want)} by hand, {len(got)} from the spec, {len(gaps)} in the pcap"] if bad else []))


# --- flowend: ended and still open flows as multisets of whole records, times in µs. The hand-written program's
# "none yet" values become the spec's.
GAPS = ("iat", "fiat", "biat", "active", "idle")


def by_hand(r, reason):
    r["reason"] = reason
    for n in GAPS:
        if r[f"{n}_n"] == 0:
            r[f"{n}_min"], r[f"{n}_max"] = None, 0
    if r["bwd_pkts"] == 0:
        r["bwd_len_min"], r["init_win_bwd_last"] = None, 0
    r["init_win_bwd_last"] = max(r["init_win_bwd_last"], 0)
    for f in ("init_win_fwd", "init_win_bwd_first"):
        r[f] = None if r[f] == -1 else r[f]
    return r


def flowend():
    refs = {"ddos0112_p0": ("flowend/out/ddos0112_p0.ended", "flowend/out/ddos0112_p0.open"), "wed60": ("flowend/run/wed60_raw.ref_ended", "flowend/run/wed60_raw.ref_open")}
    for name in ("ddos0112_p0", "wed60", "ids2017_wed"):
        ended, still = (DATA / f"{p}.jsonl" for p in refs[name]) if name in refs else (OUT / f"{name}.hand_{k}.jsonl" for k in ("ended", "open"))
        want = [by_hand(r, r["reason"]) for r in lines(ended)] + [by_hand(r, 0) for r in lines(still)]
        got = lines(OUT / f"{name}.flowend.jsonl")
        for r in got:
            for n in GAPS:
                r[f"{n}_sum"] = signed(r[f"{n}_sum"])
        derived = {d["name"] for d in json.loads((OUT / "in/flowend.json").read_text())["derived"]}
        # wed60's output is older than the sample version of std in the definition: only what eBPF wrote.
        fields = [f for f in want[0] if f in got[0] and f not in ("ts_ms", "feature") and not (name == "wed60" and f in derived)]
        raw = [f for f in fields if f not in derived]
        row = lambda r: tuple(r[f] for f in fields)
        w, g = Counter(map(row, want)), Counter(map(row, got))
        same = sum((w & g).values())
        at = {f: i for i, f in enumerate(fields)}
        left, extra = list((w - g).elements()), list((g - w).elements())
        # Allowed: flows without ports (one per address pair by hand, one per protocol in the spec), and flows whose
        # packets go back in time (signed smallest and largest gaps by hand).
        ident = lambda r: tuple(r[at[f]] for f in ("saddr", "daddr", "sport", "dport", "proto", "first_us"))
        spec = defaultdict(list)
        for r in extra:
            spec[ident(r)].append(r)
        no_ports = back = 0
        bad = []
        for r in left:
            if r[at["proto"]] == 0:
                no_ports += 1
                continue
            near = spec.get(ident(r), [])
            off = [f for f in fields if not near or r[at[f]] != near[0][at[f]]]
            if near and all(f.endswith(("_min", "_max", "_mean", "_std")) and f.split("_")[0] in GAPS for f in off) and any(r[at[f"{n}_min"]] is not None and r[at[f"{n}_min"]] < 0 for n in GAPS):
                back += 1
                near.pop(0)
                continue
            bad.append(f"{ident(r)}: " + (", ".join(f"{f} by hand {r[at[f]]} spec {near[0][at[f]]}" for f in off[:6]) if near else "not in the spec's"))
        left_over = sum(1 for rs in spec.values() for r in rs if r[at["proto"]] != 0) - sum(1 for b in bad if "not in" not in b)
        report(f"flowend {name} ({len(fields)} fields, {len(raw)} not derived)", same, len(want),
               f" ({no_ports} without ports and {back} with times going back differ as expected; {len(got)} from the spec)", len(bad) + max(left_over, 0), bad)


window()
ladder()
flowend()
sys.exit(failed)
