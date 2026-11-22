"""Compare flowend records (wnc-gw features test output) with an official CICFlowMeter CSV.

usage: python3 -I compare_csv.py --csv-zip Z --members M1,M2 --ended E.jsonl --open O.jsonl
         --seg-start S --seg-end S --tz-hours H --flags ids2017|ddos2019 --out DIR [--minute]
  --flags: which column order the CSV's flag counts use
  --tz-hours: hours to add to the CSV's local time to get UTC
  --minute: the CSV's Timestamp has minute precision (CIC-IDS2017); flows of one 5-tuple that
            start in the same minute are paired by packets and duration (all orders for up to 6
            flows, greedy above that)
Only CSV flows that lie entirely in [seg-start, seg-end] and whose 5-tuple has no CSV flow
starting in the hour before seg-start are compared. Writes DIR/summary.json, DIR/features.tsv,
DIR/mismatches.tsv (up to 20 examples per feature).
"""

import csv
import io
import itertools
import json
import math
import os
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone

GROUPS = [
    ("Flow Duration", ["Flow Duration"]),
    ("packets and bytes", ["Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
                           "Total Length of Bwd Packets"]),
    ("fwd/bwd length", ["Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
                        "Fwd Packet Length Std", "Bwd Packet Length Max", "Bwd Packet Length Min",
                        "Bwd Packet Length Mean", "Bwd Packet Length Std"]),
    ("all length", ["Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std",
                    "Packet Length Variance"]),
    ("rates", ["Flow Bytes/s", "Flow Packets/s", "Fwd Packets/s", "Bwd Packets/s"]),
    ("IAT", ["Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Total", "Fwd IAT Mean",
             "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std",
             "Bwd IAT Max", "Bwd IAT Min"]),
    ("PSH/URG by direction", ["Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags"]),
    ("flag counts", ["FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
                     "URG Flag Count", "CWE Flag Count", "ECE Flag Count"]),
    ("header length", ["Fwd Header Length", "Bwd Header Length", "Fwd Header Length.1"]),
    ("ratio and averages", ["Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size",
                            "Avg Bwd Segment Size"]),
    ("bulk", ["Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate", "Bwd Avg Bytes/Bulk",
              "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate"]),
    ("subflow", ["Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes"]),
    ("initial and minimum", ["Init_Win_bytes_forward", "Init_Win_bytes_backward", "act_data_pkt_fwd",
                             "min_seg_size_forward"]),
    ("active/idle", ["Active Mean", "Active Std", "Active Max", "Active Min", "Idle Mean", "Idle Std",
                     "Idle Max", "Idle Min"]),
]


def sample_std(pop, n):
    if pop is None or n is None or n < 2:
        return 0.0
    return pop * math.sqrt(n / (n - 1))


def sample_var(pop, n):
    if pop is None or n is None or n < 2:
        return 0.0
    return pop * n / (n - 1)


def stat_or_zero(r, n_field, value):
    return value if r[n_field] > 0 else 0


def rate(r, count):
    return r[count] / r["duration_s"] if r["duration"] > 0 else None


# The CSVs' eight flag-count columns hold the first packet's flags in Java 8 HashMap order
# (RST, PSH, ECE, SYN, ACK, FIN, URG, CWR); in CIC-DDoS2019 shifted one column right (see README).
FLAG_ORDER = {
    "ids2017": ["rst", "psh", "ece", "syn", "ack", "fin", "urg", "cwr"],
    "ddos2019": [None, "rst", "psh", "ece", "syn", "ack", "fin", "urg"],
}


def ours(r, flags):
    """CSV column -> value computed from the record (raw fields and wnc-gw's derived fields)."""
    bwd = r["bwd_pkts"] > 0
    z = lambda v: 0 if v is None else v
    m = {
        "Flow Duration": r["duration"],
        "Total Fwd Packets": r["fwd_pkts"],
        "Total Backward Packets": r["bwd_pkts"],
        "Total Length of Fwd Packets": r["fwd_bytes"],
        "Total Length of Bwd Packets": r["bwd_bytes"],
        "Fwd Packet Length Max": r["fwd_len_max"],
        "Fwd Packet Length Min": r["fwd_len_min"],
        "Fwd Packet Length Mean": r["fwd_len_mean"],
        "Fwd Packet Length Std": sample_std(r["fwd_len_std"], r["fwd_pkts"]),
        "Bwd Packet Length Max": r["bwd_len_max"] if bwd else 0,
        "Bwd Packet Length Min": r["bwd_len_min"] if bwd else 0,
        "Bwd Packet Length Mean": z(r["bwd_len_mean"]),
        "Bwd Packet Length Std": sample_std(r["bwd_len_std"], r["bwd_pkts"]),
        "Min Packet Length": r["len_min"],
        "Max Packet Length": r["len_max"],
        "Packet Length Mean": r["len_mean"],
        "Packet Length Std": sample_std(r["len_std"], r["len_n"]),
        "Packet Length Variance": sample_var(r["len_var"], r["len_n"]),
        "Flow Bytes/s": r["flow_bytes_s"] if r["flow_bytes_s"] is not None else (math.inf if r["bytes"] else math.nan),
        "Flow Packets/s": r["flow_pkts_s"] if r["flow_pkts_s"] is not None else math.inf,
        "Fwd Packets/s": z(r["fwd_pkts_s"]),
        "Bwd Packets/s": z(r["bwd_pkts_s"]),
        "Flow IAT Mean": r["iat_mean"],
        "Flow IAT Std": sample_std(r["iat_std"], r["iat_n"]),
        "Flow IAT Max": r["iat_max"],
        "Flow IAT Min": r["iat_min"],
        "Fwd IAT Total": stat_or_zero(r, "fiat_n", r["fiat_sum"]),
        "Fwd IAT Mean": z(r["fiat_mean"]),
        "Fwd IAT Std": sample_std(r["fiat_std"], r["fiat_n"]),
        "Fwd IAT Max": stat_or_zero(r, "fiat_n", r["fiat_max"]),
        "Fwd IAT Min": stat_or_zero(r, "fiat_n", r["fiat_min"]),
        "Bwd IAT Total": stat_or_zero(r, "biat_n", r["biat_sum"]),
        "Bwd IAT Mean": z(r["biat_mean"]),
        "Bwd IAT Std": sample_std(r["biat_std"], r["biat_n"]),
        "Bwd IAT Max": stat_or_zero(r, "biat_n", r["biat_max"]),
        "Bwd IAT Min": stat_or_zero(r, "biat_n", r["biat_min"]),
        # only the first packet, which is always counted as forward
        "Fwd PSH Flags": r["psh_first"],
        "Bwd PSH Flags": 0,
        "Fwd URG Flags": r["urg_first"],
        "Bwd URG Flags": 0,
        "Fwd Header Length": r["fwd_hdr"],
        "Bwd Header Length": r["bwd_hdr"],
        "Fwd Header Length.1": r["fwd_hdr"],
        "Down/Up Ratio": r["down_up_int"],
        "Average Packet Size": r["avg_pkt_size"],
        "Avg Fwd Segment Size": z(r["fwd_len_mean"]),
        "Avg Bwd Segment Size": z(r["bwd_len_mean"]),
        "Fwd Avg Bytes/Bulk": 0, "Fwd Avg Packets/Bulk": 0, "Fwd Avg Bulk Rate": 0,
        "Bwd Avg Bytes/Bulk": 0, "Bwd Avg Packets/Bulk": 0, "Bwd Avg Bulk Rate": 0,
        "Subflow Fwd Packets": r["fwd_pkts"],
        "Subflow Fwd Bytes": r["fwd_bytes"],
        "Subflow Bwd Packets": r["bwd_pkts"],
        "Subflow Bwd Bytes": r["bwd_bytes"],
        "Init_Win_bytes_forward": r["init_win_fwd"],
        "Init_Win_bytes_backward": r["init_win_bwd_last"],
        "act_data_pkt_fwd": r["act_data_fwd"],
        "min_seg_size_forward": r["min_seg_fwd"],
        "Active Mean": z(r["active_mean"]),
        "Active Std": sample_std(r["active_std"], r["active_n"]),
        "Active Max": stat_or_zero(r, "active_n", r["active_max"]),
        "Active Min": stat_or_zero(r, "active_n", r["active_min"]),
        "Idle Mean": z(r["idle_mean"]),
        "Idle Std": sample_std(r["idle_std"], r["idle_n"]),
        "Idle Max": stat_or_zero(r, "idle_n", r["idle_max"]),
        "Idle Min": stat_or_zero(r, "idle_n", r["idle_min"]),
    }
    for column, flag in zip(FLAG_COLUMNS, FLAG_ORDER[flags]):
        m[column] = r[f"{flag}_first"] if flag else 0
    return m


FLAG_COLUMNS = ["FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
                "URG Flag Count", "CWE Flag Count", "ECE Flag Count"]
FLAG_FIELDS = [f"{f}_{w}" for w in ("first", "all") for f in ("fin", "syn", "rst", "psh", "ack", "urg", "cwr", "ece")]

# Other readings of a column, to see which one the CSV follows.
VARIANTS = {
    "FIN Flag Count": {"first packet, not swapped": "fin_first", "all packets": "fin_all"},
    "SYN Flag Count": {"first packet, not swapped": "syn_first", "all packets": "syn_all"},
    "PSH Flag Count": {"first packet, not swapped": "psh_first", "all packets": "psh_all"},
    "URG Flag Count": {"first packet, not swapped": "urg_first", "all packets": "urg_all"},
    "RST Flag Count": {"all packets": "rst_all"},
    "ACK Flag Count": {"all packets": "ack_all"},
    "CWE Flag Count": {"all packets": "cwr_all"},
    "ECE Flag Count": {"all packets": "ece_all"},
    "Fwd PSH Flags": {"all fwd packets": "fwd_psh_all"},
    "Bwd PSH Flags": {"all bwd packets": "bwd_psh_all"},
    "Fwd URG Flags": {"all fwd packets": "fwd_urg_all"},
    "Bwd URG Flags": {"all bwd packets": "bwd_urg_all"},
    "Init_Win_bytes_backward": {"first bwd packet": "init_win_bwd_first"},
}


def num(text):
    text = text.strip()
    if text in ("Infinity", "inf"):
        return math.inf
    if text in ("NaN", "nan", ""):
        return math.nan
    return float(text)


def printed_tolerance(text):
    """Half a unit in the last digit the CSV printed (CIC-IDS2017 rounds values >= 1e7 to 3 digits)."""
    text = text.strip().lower()
    mantissa, _, exponent = text.partition("e")
    decimals = len(mantissa.partition(".")[2])
    return 0.5 * 10 ** (int(exponent or 0) - decimals)


def same(a, b, tol=0.0):
    if a is None:
        return False, math.inf
    a = float(a)
    if math.isnan(b) or math.isnan(a):
        return math.isnan(a) and math.isnan(b), (0.0 if math.isnan(a) and math.isnan(b) else math.inf)
    if math.isinf(a) or math.isinf(b):
        return a == b, (0.0 if a == b else math.inf)
    err = abs(a - b) / max(abs(b), 1e-12) if a != b else 0.0
    return abs(a - b) <= tol + 1e-9 * max(1.0, abs(b)), err


def parse_ts(text, tz_hours, minute):
    text = text.strip()
    if minute:
        for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M"):
            try:
                t = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            raise ValueError(text)
        if t.hour < 7:
            t = t.replace(hour=t.hour + 12)
        t = t.replace(second=0)
    else:
        t = datetime.strptime(text, "%Y-%m-%d %H:%M:%S.%f")
    epoch = t.replace(tzinfo=timezone.utc).timestamp() + tz_hours * 3600
    return round(epoch * 1_000_000)


def endpoints(src, sport, dst, dport, proto):
    a, b = (src, int(sport)), (dst, int(dport))
    return (min(a, b), max(a, b), int(proto))


def read_csv(path, members, tz_hours, minute, seg_start, seg_end):
    rows, before = [], set()
    with zipfile.ZipFile(path) as z:
        for member in members:
            with z.open(member) as raw:
                reader = csv.reader(io.TextIOWrapper(raw, encoding="latin-1", newline=""))
                header = [h.strip() for h in next(reader)]
                seen = Counter()
                names = []
                for h in header:
                    names.append(h if seen[h] == 0 else f"{h}.{seen[h]}")
                    seen[h] += 1
                col = {n: i for i, n in enumerate(names)}
                ts_i = col["Timestamp"]
                for line_no, row in enumerate(reader):
                    if len(row) < len(names) or not row[ts_i].strip():
                        continue
                    start = parse_ts(row[ts_i], tz_hours, minute)
                    tup = endpoints(row[col["Source IP"]].strip(), row[col["Source Port"]], row[col["Destination IP"]].strip(),
                                    row[col["Destination Port"]], row[col["Protocol"]])
                    if seg_start - 3600e6 <= start < seg_start:
                        before.add(tup)
                    if start < seg_start or start > seg_end:
                        continue
                    rows.append({"tuple": tup, "start": start, "row": row, "col": col, "member": member, "line": line_no})
    return rows, before


IDENTITY = ("Total Fwd Packets", "Total Backward Packets", "Flow Duration")


def identity(c, r):
    """How many of packets fwd/bwd and duration agree; used only to pair flows of one 5-tuple that
    start in the same minute (the CSV gives no finer start time)."""
    row, col = c["row"], c["col"]
    return sum(num(row[col[n]]) == v for n, v in (("Total Fwd Packets", r["fwd_pkts"]),
               ("Total Backward Packets", r["bwd_pkts"]), ("Flow Duration", r["duration"])))


def load_ours(paths):
    out = []
    for path in paths:
        with open(path) as f:
            for line in f:
                if not line.startswith("{"):
                    continue
                r = json.loads(line)
                if r["fwd_pkts"] + r["bwd_pkts"] < 2:
                    continue
                r["tuple"] = endpoints(r["saddr"], r["sport"], r["daddr"], r["dport"], r["proto"])
                out.append(r)
    return out


def main(argv):
    minute = "--minute" in argv
    args = [a for a in argv if a != "--minute"]
    opts = dict(zip(args[::2], args[1::2]))
    seg_start, seg_end = float(opts["--seg-start"]) * 1e6, float(opts["--seg-end"]) * 1e6
    tz_hours = float(opts["--tz-hours"])
    rows, before = read_csv(opts["--csv-zip"], opts["--members"].split(","), tz_hours, minute, seg_start, seg_end)
    recs = load_ours([opts["--ended"], opts["--open"]])
    slack = 60e6 if minute else 0
    eligible, excluded = [], Counter()
    for c in rows:
        dur = num(c["row"][c["col"]["Flow Duration"]])
        if c["start"] + slack + dur > seg_end:
            excluded["ends after the segment"] += 1
        elif minute and c["start"] < seg_start + 60e6 and seg_start % 60e6:
            excluded["starts in the segment's first, partial minute"] += 1
        elif c["tuple"] in before:
            excluded["5-tuple has a CSV flow in the hour before the segment"] += 1
        else:
            eligible.append(c)

    def bucket_of(start):
        return int(start // 60e6) if minute else int(start)

    mine = defaultdict(list)
    for r in sorted(recs, key=lambda r: r["first_us"]):
        mine[(r["tuple"], bucket_of(r["first_us"]))].append(r)
    theirs = defaultdict(list)
    for c in eligible:
        theirs[(c["tuple"], bucket_of(c["start"]))].append(c)
    pairs, unmatched = [], Counter()
    unmatched_rows = []
    ambiguous = ambiguous_rows = 0
    for k, cs in theirs.items():
        ms = mine.get(k, [])
        if len(ms) == len(cs) == 1:
            pairs.append((cs[0], ms[0]))
            cs[0]["unique"] = True
        elif len(ms) == len(cs):
            ambiguous += 1
            ambiguous_rows += len(cs)
            if len(cs) <= 6:
                best = max(itertools.permutations(ms), key=lambda perm: sum(identity(c, m) for c, m in zip(cs, perm)))
                pairs.extend(zip(cs, best))
            else:
                scored = sorted(((identity(c, m), i, j) for i, c in enumerate(cs) for j, m in enumerate(ms)), reverse=True)
                used_c, used_m = set(), set()
                for _, i, j in scored:
                    if i not in used_c and j not in used_m:
                        used_c.add(i)
                        used_m.add(j)
                        pairs.append((cs[i], ms[j]))
        elif not ms:
            unmatched["no record with this 5-tuple and start"] += len(cs)
            unmatched_rows.extend(cs)
        else:
            unmatched_rows.extend(cs)
            unmatched[f"{'more' if len(cs) > len(ms) else 'fewer'} CSV flows than records for the 5-tuple and start"] += len(cs)

    stats = {}
    examples = defaultdict(list)
    variant_hits = defaultdict(Counter)
    flag_matrix = defaultdict(Counter)
    identity_check = {}
    direction_ok = 0
    for c, r in pairs:
        row, col = c["row"], c["col"]
        if row[col["Source IP"]].strip() == r["saddr"] and int(row[col["Source Port"]]) == r["sport"]:
            direction_ok += 1
        values = ours(r, opts["--flags"])
        proto = {6: "tcp", 17: "udp"}.get(r["proto"], "other")
        for _, names in GROUPS:
            for name in names:
                if name not in col:
                    continue
                text = row[col[name]]
                b = num(text)
                ok, err = same(values[name], b, printed_tolerance(text) if b == b and abs(b) != math.inf else 0.0)
                s = stats.setdefault(name, {"n": 0, "equal": 0, "rel_1e-6": 0, "rel_1e-3": 0, "max_rel": 0.0,
                                            "tcp": [0, 0], "udp": [0, 0], "other": [0, 0]})
                s["n"] += 1
                s["equal"] += ok
                if name in IDENTITY:
                    unique = identity_check.setdefault(name, [0, 0])
                    if c.get("unique"):
                        unique[0] += ok
                        unique[1] += 1
                s[proto][0] += ok
                s[proto][1] += 1
                s["rel_1e-6"] += ok or err <= 1e-6
                s["rel_1e-3"] += ok or err <= 1e-3
                if not ok:
                    s["max_rel"] = max(s["max_rel"], err if math.isfinite(err) else 1e300)
                    if len(examples[name]) < 20:
                        examples[name].append((c["member"], c["line"], row[col["Flow ID"]], r["first_us"], b, values[name], r["reason"]))
                for label, field in VARIANTS.get(name, {}).items():
                    variant_hits[name][label] += same(r[field], b)[0]
                if name in FLAG_COLUMNS:
                    for field in FLAG_FIELDS:
                        flag_matrix[name][field] += same(r[field], b)[0]
                    flag_matrix[name]["zero"] += b == 0
    out = opts["--out"]
    os.makedirs(out, exist_ok=True)
    summary = {
        "csv_rows_in_window": len(rows), "eligible": len(eligible), "excluded": dict(excluded),
        "matched": len(pairs), "unmatched": dict(unmatched), "records": len(recs),
        "same_direction": direction_ok,
        "reasons_of_matched_records": dict(Counter(r["reason"] for _, r in pairs)),
        "ambiguous_groups": ambiguous,
        "ambiguous_rows": ambiguous_rows,
        "identity_features_on_unique_pairs": identity_check,
        "variants": {k: dict(v) for k, v in variant_hits.items()},
        "flag_matrix": {k: dict(v) for k, v in flag_matrix.items()},
    }
    with open(f"{out}/summary.json", "w") as f:
        json.dump(summary, f, indent=1)
    with open(f"{out}/features.tsv", "w") as f:
        f.write("group\tfeature\tn\tequal\twithin_1e-6\twithin_1e-3\tmax_rel_err\ttcp_equal/n\tudp_equal/n\tother_equal/n\n")
        for group, names in GROUPS:
            for name in names:
                if name in stats:
                    s = stats[name]
                    f.write(f"{group}\t{name}\t{s['n']}\t{s['equal']}\t{s['rel_1e-6']}\t{s['rel_1e-3']}\t{s['max_rel']:.3g}\t"
                            + "\t".join(f"{s[p][0]}/{s[p][1]}" for p in ("tcp", "udp", "other")) + "\n")
    with open(f"{out}/mismatches.tsv", "w") as f:
        f.write("feature\tcsv_file\tcsv_line\tflow_id\tfirst_us\tcsv\tours\treason\n")
        for name, rows_ in examples.items():
            for e in rows_:
                f.write(f"{name}\t" + "\t".join(str(x) for x in e) + "\n")
    with open(f"{out}/unmatched.tsv", "w") as f:
        f.write("csv_file\tcsv_line\tflow_id\tstart_us\tduration\tfwd_pkts\tbwd_pkts\n")
        for c in unmatched_rows[:500]:
            row, col = c["row"], c["col"]
            f.write("\t".join(str(x) for x in (c["member"], c["line"], row[col["Flow ID"]], c["start"], row[col["Flow Duration"]],
                                               row[col["Total Fwd Packets"]], row[col["Total Backward Packets"]])) + "\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main(sys.argv[1:])
