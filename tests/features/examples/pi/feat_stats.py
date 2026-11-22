"""feat_stats.py — on the Pi after a sweep: per output file of /var/log/wnc-gw/features, records written and loss counters
one key=value line per feature: lines (current + .1), rotated (a .1 exists, so older lines are gone), last drops / seq,
timewindow's insert failures (key saddr 0.0.0.0 kind 255); seq_kept/seq_missing: for records with seq (perpacket, window),
how many seq numbers the kept lines span and how many of those are missing (ring buffer full) or repeated (window's race); only the kept files are counted"""
import json, os, sys

d = sys.argv[1] if len(sys.argv) > 1 else "/var/log/wnc-gw/features"
for f in sorted(os.listdir(d)):
    if not f.endswith(".jsonl"):
        continue
    name = f[:-6]
    lines, last, tw_fail = 0, None, None
    seqs, nseq = set(), 0
    for p in (os.path.join(d, f + ".1"), os.path.join(d, f)):
        if not os.path.exists(p):
            continue
        with open(p) as fh:
            for line in fh:
                lines += 1
                last = line
                i = line.find('"seq":')
                if i >= 0:
                    seqs.add(int(line[i + 6:].split(",", 1)[0].split("}", 1)[0]))
                    nseq += 1
                if "0.0.0.0" in line and "255" in line:
                    r = json.loads(line)
                    if r.get("saddr") == "0.0.0.0" and r.get("kind") == 255:
                        tw_fail = max(tw_fail or 0, r.get("pkts", 0))
    out = [f"name={name}", f"lines={lines}", f"rotated={int(os.path.exists(os.path.join(d, f + '.1')))}",
           f"bytes={sum(os.path.getsize(os.path.join(d, x)) for x in (f, f + '.1') if os.path.exists(os.path.join(d, x)))}"]
    if last:
        r = json.loads(last)
        for k in ("drops", "seq"):
            if k in r:
                out.append(f"last_{k}={r[k]}")
    if seqs:
        span = max(seqs) - min(seqs) + 1
        out += [f"seq_kept={span}", f"seq_missing={span - len(seqs)}", f"seq_dup={nseq - len(seqs)}"]
    if tw_fail is not None:
        out.append(f"tw_insert_fail={tw_fail}")
    print(" ".join(out))
