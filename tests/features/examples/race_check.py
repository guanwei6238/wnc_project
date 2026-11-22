"""Checks the multi-CPU race run (make_race_pcap.py replayed from two CPUs at once).

python3 -I race_check.py <run dir> <packets sent>
  fa_ladder: each snapshot at n must have sum 100 n, sumsq 10000 n, bin [96,112) n (all packets 100 bytes).
  fa_perpacket: records of 192.0.2.1, seq gaps, the drops field, gaps that went backwards (now < last,
  stored as a wrapped u64), and whether ts_ns is in seq order.
"""
import json
import os
import sys


def main():
    d, sent = sys.argv[1], int(sys.argv[2])
    snaps = [json.loads(line) for line in open(os.path.join(d, 'fa_ladder.jsonl'))]
    snaps = sorted((r for r in snaps if r['a_addr'] == '192.0.2.1'), key=lambda r: r['pkts'])
    bad = [r for r in snaps if (r['sum'], r['sumsq'], r['bins'][2]) != (100 * r['pkts'], 10000 * r['pkts'], r['pkts'])]
    print(f'ladder: snapshots {[r["pkts"] for r in snaps]}')
    print(f'  inconsistent snapshots {len(bad)}/{len(snaps)}')
    for r in bad:
        print(f'    n={r["pkts"]}: sum/100={r["sum"] / 100}, sumsq/10000={r["sumsq"] / 10000}, bin={r["bins"][2]}, drops={r["drops"]}')
    rows = [json.loads(line) for line in open(os.path.join(d, 'fa_perpacket.jsonl'))]
    rows = sorted((r for r in rows if r['saddr'] == '192.0.2.1'), key=lambda r: r['seq'])
    if not rows:
        return
    seqs = [r['seq'] for r in rows]
    gaps = sum(b - a - 1 for a, b in zip(seqs, seqs[1:]) if b != a + 1)
    back = sum(1 for r in rows if r['ipd_ns'] >= 1 << 63)
    order = sum(1 for a, b in zip(rows, rows[1:]) if b['ts_ns'] < a['ts_ns'])
    print(f'perpacket: sent {sent}, records {len(rows)}, missing seq {gaps}, largest drops field {max(r["drops"] for r in rows)}')
    print(f'  gaps that went backwards (u64 wrapped) {back}; records whose ts_ns is earlier than the previous seq {order}')


if __name__ == '__main__':
    main()
