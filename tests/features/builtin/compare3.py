"""Compares a built-in output with the same example program run separately, from `wnc-gw features test`.

python3 -I compare3.py <separate run 1> <separate run 2> <built-in> [--drop-kind5]

Both programs read bpf_ktime_get_ns() (the built-in features have no pcap-time path), so fields
that depend on when the packets were run differ between any two runs. A field that differs between
the two separate runs (its values, counted regardless of order, since a hash map's read order can
change between runs) is treated as time-dependent and not compared; every other field,
and the number of records, must be the same as a multiset. ts_ms and feature are never compared.
--drop-kind5 leaves out timewindow's kind 5 records: their key is the bucket of the gap to the host's
previous packet, so even the number of records depends on time. Prints one line: records, the fields
left out, and whether the rest is the same.
"""
import json
import sys
from collections import Counter


def load(path, kind5):
    rows = []
    with open(path) as f:
        for line in f:
            if line.startswith('{'):
                r = json.loads(line)
                if kind5 and r.get('kind') == 5:
                    continue
                r.pop('ts_ms', None)
                r.pop('feature', None)
                rows.append(r)
    return rows


def main():
    kind5 = '--drop-kind5' in sys.argv[4:]
    a, b, builtin = (load(p, kind5) for p in sys.argv[1:4])
    volatile = set()
    if len(a) != len(b):
        print(f"separate runs differ in record count ({len(a)} vs {len(b)}): not comparable")
        return 1
    fields = {k for r in a + b for k in r}
    for k in fields:
        if Counter(json.dumps(r.get(k)) for r in a) != Counter(json.dumps(r.get(k)) for r in b):
            volatile.add(k)
    keep = lambda r: json.dumps({k: v for k, v in r.items() if k not in volatile}, sort_keys=True)
    same = Counter(map(keep, a)) == Counter(map(keep, builtin))
    first = next((i for i, (x, y) in enumerate(zip(map(keep, a), map(keep, builtin))) if x != y), None)
    print(f"separate={len(a)} builtin={len(builtin)} time_fields={sorted(volatile) or '-'} same={int(same and len(a) == len(builtin))}"
          + ("" if same else f" first_difference_at={first}"))
    return 0 if same and len(a) == len(builtin) else 1


if __name__ == '__main__':
    sys.exit(main())
