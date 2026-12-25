"""Compares the "connection" spec's records with the hand-written connend program's, as multisets of whole records."""
import json, sys
from collections import Counter
from pathlib import Path

ref_dir, out_dir = map(Path, sys.argv[1:3])
CAUSE = {0: "timer", 1: "inactivity", 2: "attempt", 3: "close", 4: "reset", 5: "half_close", 6: "reuse", 7: "dns"}

def lines(p):
    with open(p) as f:
        yield from map(json.loads, f)

def history(r):
    b = r["hist_lo"].to_bytes(8, "little") + r["hist_hi"].to_bytes(8, "little")
    return b[: r["hist_len"]].decode()

def by_hand(r, cause):
    return (r["first_ns"], r["orig_h"], r["orig_p"], r["resp_h"], r["resp_p"], r["proto_name"], r["duration"], r["o_size"], r["r_size"],
            r["conn_state_name"], history(r), r["o_pkts"], r["o_ip_bytes"], r["r_pkts"], r["r_ip_bytes"], cause)

FIELDS = ["first_ns", "orig_h", "orig_p", "resp_h", "resp_p", "proto", "duration", "orig_bytes", "resp_bytes", "conn_state", "history",
          "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "ended_by"]
bad = total = 0
causes = Counter()
for p in sorted(ref_dir.glob("*.??.ring.jsonl")):
    name = p.name[: -len(".ring.jsonl")]
    want = Counter(by_hand(r, CAUSE[r["cause"]]) for r in lines(p) if r["reason"] == 2)
    want.update(by_hand(r, "timer") for r in lines(ref_dir / f"{name}.map.jsonl"))
    got = Counter()
    for r in lines(out_dir / f"{name}.jsonl"):
        got[tuple(r[f] for f in FIELDS)] += 1
        causes[r["ended_by"]] += 1
        bad += r["drops"] != 0
    missing, extra = want - got, got - want
    n = sum(want.values())
    total += n
    bad += sum(missing.values()) + sum(extra.values())
    print(f"{name}: {n} records by hand, {sum(got.values())} from the spec, {sum(missing.values())} missing, {sum(extra.values())} extra")
    for what, c in (("missing", missing), ("extra", extra)):
        for r in list(c)[:2]:
            print(f"  {what}: {r}")
print(f"{total} records, {bad} differ; ended by {dict(causes)}")
sys.exit(1 if bad or not total else 0)
