#!/bin/bash
# loop_pi.sh — Pi side of the loop latency measurement with traffic sent by the laptop (plan B topology, bridge):
#   laptop USB NIC -> Pi eth0 [wgw: br0] eth1.20; wnc-gw runs in wgw with a ring buffer feature first and a
#   map feature (interval 1) second; their output is on a tmpfs unless SD=1 is set for `up`.
# Files in /tmp/sgt: wnc-gw, fixture.o, prog.o and perpacket.json (tests/features/examples), it/ (security_gateway/tests/integration),
#   planb_pi.sh (tests/ids_inline), alloc_pi.sh (tests/cpu_alloc). Before: pi_lab_mode.sh up 1000, suricata.service stopped.
# Usage: sudo bash loop_pi.sh up                       topology, PAUSE off on eth0, tmpfs for the feature output
#        sudo [PROGRAM= ENTRY= DEFINITION=] bash loop_pi.sh start [log level]   wnc-gw run (default: the perpacket example)
#        sudo bash loop_pi.sh probe <seconds> <label>  every 0.25 s: time `wnc-gw trust list` (the same loop serves it that
#                                                      reads alerts and ends trust) and wnc-gw's state; writes probe-<label>.txt
#        sudo bash loop_pi.sh summary <label>          one key=value line for that probe window
#        sudo bash loop_pi.sh stop | down              down: PAUSE on, remove the topology, eth0 back up
D=/tmp/sgt; W="ip netns exec wgw"; F=/var/log/wnc-gw/features
case "$1" in
up)
	bash $D/planb_pi.sh up
	bash $D/alloc_pi.sh pause off
	mkdir -p $F
	[ -n "$SD" ] || mountpoint -q $F || mount -t tmpfs -o size=700m,mode=0750 wncgw-features $F
	;;
start)
	printf '%%YAML 1.1\n---\ninclude: /etc/suricata/suricata.yaml\ndefault-rule-path: %s/it\nrule-files:\n  - canary.rules\n' $D > $D/suricata.yaml
	cat > $D/setting.toml <<-TOML
	mode = "bridge"
	xdp = "off"
	protection = "ids"

	[ports]
	lan = "eth0"
	wan = "eth1.20"

	[suricata]
	config = "$D/suricata.yaml"

	[[features]]
	name = "ring_first"
	program = "${PROGRAM:-$D/prog.o}"
	entry = "${ENTRY:-perpacket}"
	definition = "${DEFINITION:-$D/perpacket.json}"
	hook = "tc-egress"

	[[features]]
	name = "map_second"
	program = "$D/fixture.o"
	entry = "reads_tc"
	definition = "$D/it/fixture_flows.json"
	hook = "tc-egress"
	interval = 1
	TOML
	rm -f $F/*
	$W $D/wnc-gw --log-level "${2:-info}" -c $D/setting.toml run > $D/run.out 2> $D/run.log &
	for i in $(seq 120); do grep -q "traffic is inspected" $D/run.log && break; sleep 0.5; done
	grep -q "traffic is inspected" $D/run.log || { echo "not ready"; tail -8 $D/run.log; grep -E "^error" $D/run.out | head -5; exit 1; }
	grep -E "feature program attached|G01[0-9]" $D/run.log | cut -c29-170
	echo ready
	;;
probe)
	secs=$2; out=$D/probe-$3.txt; p=$(pgrep -x wnc-gw | head -1)
	s() { $W cat /sys/class/net/$1/statistics/$2; }
	{
		echo "start $(date +%s%3N) cpu $(awk '{ s += $1 } END { print s }' /proc/$p/task/*/schedstat) rx0 $(s eth0 rx_packets) tx1 $(s eth1.20 tx_packets) miss0 $(s eth0 rx_missed_errors)"
		end=$(($(date +%s) + secs))
		while [ "$(date +%s)" -lt "$end" ]; do
			a=$(date +%s%3N)
			if $W $D/wnc-gw trust list > /dev/null 2>&1; then r=ok; else r=fail; fi
			b=$(date +%s%3N)
			read -r _ _ st _ < <(sed 's/([^)]*)/x/' /proc/$p/stat)
			echo "probe $a $r $((b - a)) $st"
			sleep 0.25
		done
		echo "end $(date +%s%3N) cpu $(awk '{ s += $1 } END { print s }' /proc/$p/task/*/schedstat) rx0 $(s eth0 rx_packets) tx1 $(s eth1.20 tx_packets) miss0 $(s eth0 rx_missed_errors)"
	} > "$out" 2>&1
	;;
summary)
	python3 - $D/probe-$2.txt $F <<'PY'
import glob, json, sys
probe, feat = sys.argv[1], sys.argv[2]
rows = [l.split() for l in open(probe)]
start = next(r for r in rows if r[0] == "start"); end = next(r for r in rows if r[0] == "end")
t0, t1 = int(start[1]), int(end[1])
ok = sorted(int(r[3]) for r in rows if r[0] == "probe" and r[2] == "ok")
fails = [int(r[3]) for r in rows if r[0] == "probe" and r[2] == "fail"]
dstate = sum(1 for r in rows if r[0] == "probe" and r[4] == "D")
def lines(name):
    out = []
    for path in sorted(glob.glob(f"{feat}/{name}.jsonl*"), reverse=True):
        for line in open(path):
            try: out.append(json.loads(line))
            except ValueError: pass
    return out
maps = sorted({r["ts_ms"] for r in lines("map_second")})
inside = [t for t in maps if t0 <= t <= t1]
edges = [t0] + inside + [t1]
gap = max(b - a for a, b in zip(edges, edges[1:])) / 1000
ring = [r for r in lines("ring_first") if t0 <= r["ts_ms"] <= t1]
drops = (max(r["drops"] for r in ring) - min(r["drops"] for r in ring)) if ring and "drops" in ring[0] else "?"
kept = len(ring)
rx = int(end[5]) - int(start[5]); tx = int(end[7]) - int(start[7]); miss = int(end[9]) - int(start[9])
cpu = (int(end[3]) - int(start[3])) / 1e6 / (t1 - t0) * 100
print(f"rx={rx} forwarded={tx} nic_miss={miss} ring_kept>={kept} ring_dropped={drops} list_p50={ok[len(ok)//2] if ok else '-'}ms list_max={ok[-1] if ok else '-'}ms "
      f"no_answer={len(fails)} map_reads={len(inside)} map_gap={gap:.1f}s gw_cpu={cpu:.0f}% D_state={dstate}/{len(ok) + len(fails)}")
PY
	;;
stop)
	pkill -INT -x wnc-gw
	for i in $(seq 240); do pgrep -x wnc-gw > /dev/null || { echo "wnc-gw stopped after $((i / 2)) s"; break; }; sleep 0.5; done
	pgrep -x wnc-gw > /dev/null && echo "wnc-gw still running after 120 s"
	grep -E " (WARN|ERROR) " $D/run.log | cut -c29-190 | sort | uniq -c | sort -rn | head -8
	;;
down)
	bash $D/alloc_pi.sh pause on
	bash $D/planb_pi.sh down
	ip link set eth0 up
	mountpoint -q $F && umount $F
	;;
esac
