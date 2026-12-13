"""nopass.py <kvl>: per-packet CPU of T/S9/S9I/N9/B9 and their differences per round, without night.py's loss condition
(routed C17_Benign.gw always arrives 372-377 packets short, 0.235%, in every workload). total = whole-Pi CPU;
gw and sur_w are thread run times and, without IRQ_TIME_ACCOUNTING on the Pi, include softirq time that interrupted them."""
import sys, collections
def load(p):
    rows=[]
    for line in open(p):
        d=dict(kv.split("=",1) for kv in line.split() if "=" in kv)
        if d: rows.append(d)
    return rows
rows=load(sys.argv[1])
bpf = any(r.get("bpfstats")=="1" for r in rows)
g=collections.defaultdict(dict)
for r in rows:
    g[(r["mode"],r["slice"],int(r["pps"]),r["round"])][r["workload"]]=r
def comp(r):
    tot=float(r["us_per_pkt"]); gw=float(r["gw_ns"])/float(r["pi_in"])/1000; sw=float(r["sur_w_us_per_pkt"])
    e=float(r["bpf_ns"])/float(r["pi_in"])/1000 if bpf and "bpf_ns" in r else 0.0
    return dict(total=tot,gw=gw,sur_w=sw,ebpf=e,rest=tot-gw-sw-e)
keys=sorted(set(k[:3] for k in g))
for mode,sl,pps in keys:
    print(f"## {mode} {sl} @{pps//1000}k")
    rounds=sorted(r for (m,s,p,r) in g if (m,s,p)==(mode,sl,pps))
    for wl in ("T","S9","S9I","N9","B9"):
        vals=[comp(g[(mode,sl,pps,r)][wl]) for r in rounds if wl in g[(mode,sl,pps,r)]]
        if not vals: continue
        sh=[g[(mode,sl,pps,r)][wl]["short"]+"/"+g[(mode,sl,pps,r)][wl]["cap_loss_pct"] for r in rounds if wl in g[(mode,sl,pps,r)]]
        print(f"  {wl:3}", " ".join(f"{k}={sum(v[k] for v in vals)/len(vals):.2f}" for k in vals[0]), "short/cap_loss:", sh)
    for a,b in (("B9","S9"),("N9","S9"),("B9","N9"),("S9I","S9"),("N9","S9I")):
        ds=[]
        for r in rounds:
            w=g[(mode,sl,pps,r)]
            if a in w and b in w:
                ca,cb=comp(w[a]),comp(w[b]); ds.append({k:ca[k]-cb[k] for k in ca})
        if ds:
            print(f"  {a}-{b}", " ".join(f"{k}={sum(d[k] for d in ds)/len(ds):+.2f}({'/'.join(f'{d[k]:+.2f}' for d in ds)})" for k in ds[0]))
