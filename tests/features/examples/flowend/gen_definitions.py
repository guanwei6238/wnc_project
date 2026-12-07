"""Writes ended.json (ring buffer ENDED) and open.json (hash map FLOWS) from struct Flow in src/main.rs.

usage: python3 -I gen_definitions.py   (run in this directory after changing struct Flow)
"""

import json
import re

TYPES = {"u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64"}


def d(name, op, **kw):
    return dict(name=name, op=op, **kw)


DERIVED = [
    d("duration", "sub", args=["last_us", "first_us"]),
    d("duration_s", "scale", of="duration", by=1e-6),
    d("pkts", "add", args=["fwd_pkts", "bwd_pkts"]),
    d("bytes", "add", args=["fwd_bytes", "bwd_bytes"]),
    d("flow_bytes_s", "div", args=["bytes", "duration_s"]),
    d("flow_pkts_s", "div", args=["pkts", "duration_s"]),
    d("fwd_pkts_s", "div", args=["fwd_pkts", "duration_s"]),
    d("bwd_pkts_s", "div", args=["bwd_pkts", "duration_s"]),
    d("fwd_len_mean", "mean", sum="fwd_bytes", count="fwd_pkts"),
    d("fwd_len_std", "std", sum="fwd_bytes", sumsq="fwd_sumsq", count="fwd_pkts", sample=True),
    d("bwd_len_mean", "mean", sum="bwd_bytes", count="bwd_pkts"),
    d("bwd_len_std", "std", sum="bwd_bytes", sumsq="bwd_sumsq", count="bwd_pkts", sample=True),
    d("len_sum", "add", args=["bytes", "first_len"]),
    d("first_sq", "mul", args=["first_len", "first_len"]),
    d("dir_sumsq", "add", args=["fwd_sumsq", "bwd_sumsq"]),
    d("len_sumsq", "add", args=["dir_sumsq", "first_sq"]),
    d("len_mean", "mean", sum="len_sum", count="len_n"),
    d("len_var", "var", sum="len_sum", sumsq="len_sumsq", count="len_n", sample=True),
    d("len_std", "std", sum="len_sum", sumsq="len_sumsq", count="len_n", sample=True),
    d("avg_pkt_size", "div", args=["len_sum", "pkts"]),
    d("down_up", "div", args=["bwd_pkts", "fwd_pkts"]),
    d("down_up_int", "bucket", of="down_up", edges=list(range(1, 257))),
    d("iat_mean", "mean", sum="iat_sum", count="iat_n"),
    d("iat_std", "std", sum="iat_sum", sumsq="iat_sumsq", count="iat_n", sample=True),
    d("fiat_mean", "mean", sum="fiat_sum", count="fiat_n"),
    d("fiat_std", "std", sum="fiat_sum", sumsq="fiat_sumsq", count="fiat_n", sample=True),
    d("biat_mean", "mean", sum="biat_sum", count="biat_n"),
    d("biat_std", "std", sum="biat_sum", sumsq="biat_sumsq", count="biat_n", sample=True),
    d("active_mean", "mean", sum="active_sum", count="active_n"),
    d("active_std", "std", sum="active_sum", sumsq="active_sumsq", count="active_n", sample=True),
    d("idle_mean", "mean", sum="idle_sum", count="idle_n"),
    d("idle_std", "std", sum="idle_sum", sumsq="idle_sumsq", count="idle_n", sample=True),
]

KEY = [{"name": "a_addr", "type": "ipv4"}, {"name": "b_addr", "type": "ipv4"},
       {"name": "a_port", "type": "u16", "endian": "big"}, {"name": "b_port", "type": "u16", "endian": "big"},
       {"name": "k_proto", "type": "u8"}]


def value_fields():
    src = open("src/main.rs").read()
    body = re.search(r"pub struct Flow \{(.*?)\n\}", src, re.S).group(1)
    out = []
    for name, ty in re.findall(r"(\w+): (\w+),", body):
        assert ty in TYPES, ty
        f = {"name": name, "type": "ipv4" if name in ("saddr", "daddr") else ty}
        if name in ("sport", "dport"):
            f["endian"] = "big"
        out.append(f)
    return out


def dump(obj):
    lines = ["{", f'  "map": {json.dumps(obj["map"])},']
    if "key" in obj:
        lines.append('  "key": [' + ", ".join(json.dumps(k) for k in obj["key"]) + "],")
    lines.append('  "value": [\n    ' + ",\n    ".join(json.dumps(v) for v in obj["value"]) + "],")
    lines.append('  "derived": [\n    ' + ",\n    ".join(json.dumps(v) for v in obj["derived"]) + "]")
    return "\n".join(lines) + "\n}\n"


value = value_fields()
with open("ended.json", "w") as f:
    f.write(dump({"map": "ENDED", "value": value, "derived": DERIVED}))
with open("open.json", "w") as f:
    f.write(dump({"map": "FLOWS", "key": KEY, "value": value, "derived": DERIVED}))
print(f"{len(value)} value fields, {len(DERIVED)} derived")
