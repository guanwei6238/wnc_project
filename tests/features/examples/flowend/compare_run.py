"""Compare flowend records from wnc-gw run (replayed traffic, kernel clock) with features test on the same packets.

usage: python3 -I compare_run.py <prefix>
  reads <prefix>.flowend_ended.jsonl, <prefix>.flowend_open.jsonl (last read of each key),
  <prefix>.ref_ended.jsonl, <prefix>.ref_open.jsonl
Flows are paired by 5-tuple in order of start. Counts, lengths, headers, flags and windows must be equal;
times differ by the replay's timing, so their differences are summarized.
"""

import json
import statistics
import sys
from collections import defaultdict

EXACT = ["fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes", "fwd_sumsq", "bwd_sumsq", "fwd_hdr", "bwd_hdr",
         "fwd_len_min", "fwd_len_max", "bwd_len_min", "bwd_len_max", "len_min", "len_max", "first_len",
         "act_data_fwd", "min_seg_fwd", "init_win_fwd", "init_win_bwd_last", "fin_first", "syn_first", "rst_first",
         "psh_first", "ack_first", "urg_first", "cwr_first", "ece_first", "fin_all", "syn_all", "rst_all", "psh_all",
         "ack_all", "reason", "iat_n", "fiat_n", "biat_n"]
TIMES = ["duration", "iat_mean", "iat_max", "fiat_mean", "biat_mean", "active_n", "idle_n"]


def load(ended, open_):
    """The ring buffer's records, and the flows still open at the last read of the hash map."""
    rows = [json.loads(line) for line in open(ended) if line.startswith("{")]
    snapshot = [json.loads(line) for line in open(open_) if line.startswith("{")]
    last = max((r["ts_ms"] for r in snapshot), default=0)
    rows += [r for r in snapshot if r["ts_ms"] == last]
    rows = [r for r in rows if r["fwd_pkts"] + r["bwd_pkts"] >= 2]
    by = defaultdict(list)
    for r in rows:
        ends = sorted([(r["saddr"], r["sport"]), (r["daddr"], r["dport"])])
        by[(tuple(ends), r["proto"])].append(r)
    for v in by.values():
        v.sort(key=lambda r: r["first_us"])
    return by


def main(prefix):
    run = load(f"{prefix}.flowend_ended.jsonl", f"{prefix}.flowend_open.jsonl")
    ref = load(f"{prefix}.ref_ended.jsonl", f"{prefix}.ref_open.jsonl")
    paired = only_run = only_ref = 0
    equal = defaultdict(int)
    diffs = defaultdict(list)
    examples = defaultdict(list)
    for k in set(run) | set(ref):
        a, b = run.get(k, []), ref.get(k, [])
        only_run += max(0, len(a) - len(b))
        only_ref += max(0, len(b) - len(a))
        for x, y in zip(a, b):
            paired += 1
            for f in EXACT:
                ok = x[f] == y[f]
                equal[f] += ok
                if not ok and len(examples[f]) < 5:
                    examples[f].append((k, x[f], y[f]))
            for f in TIMES:
                if x[f] is not None and y[f] is not None:
                    diffs[f].append(abs(x[f] - y[f]))
    print(f"flows: paired {paired}, only in run {only_run}, only in features test {only_ref}")
    print("exact fields (equal / paired):")
    for f in EXACT:
        print(f"  {f:18} {equal[f]}/{paired}" + (f"  e.g. {examples[f][:2]}" if examples[f] else ""))
    print("time fields, |run - test| (µs; active_n, idle_n: count):")
    for f in TIMES:
        d = sorted(diffs[f])
        if d:
            print(f"  {f:10} n={len(d)} equal={sum(v == 0 for v in d)} median={statistics.median(d):.1f} "
                  f"p99={d[int(len(d) * 0.99) - 1 if len(d) > 1 else 0]:.1f} max={d[-1]:.1f}")


if __name__ == "__main__":
    main(sys.argv[1])
