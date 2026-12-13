#!/bin/bash
# measure_loop.sh — how long wnc-gw's loop takes to answer while a ring buffer feature gets records
# (routed netns testbed; tcpreplay sends UDP from cli to srv at each rate in RATES for SECS
# seconds). The probe is `wnc-gw trust list`, which the same loop serves that reads alerts and ends
# trust; no_answer counts the probes that got none within the client's 5 s. A measurement, not a
# scenario: it prints a table and always exits 0. Needs tcpreplay.
#   PROGRAM, ENTRY, DEFINITION   the ring buffer feature (default: programs/ring.o, 41 derived fields)
# Usage: [RATES="2000 5000 ..."] [SECS=10] bash measure_loop.sh   (in the container or under run_pi.sh --)
. "$(dirname "$0")/lib.sh"
routed_topology
prog=${PROGRAM:-$IT/programs/ring.o} entry=${ENTRY:-emits} def=${DEFINITION:-$IT/programs/ring.json}
EXTRA_SETTINGS="
[[features]]
name = \"ring_first\"
program = \"$prog\"
entry = \"$entry\"
definition = \"$def\"
hook = \"tc-egress\"

[[features]]
name = \"map_second\"
program = \"/fixture/fixture.o\"
entry = \"reads_tc\"
definition = \"$IT/fixture_flows.json\"
hook = \"tc-egress\"
interval = 1"
AUTO=false PROTECTION=ids gw_start || exit 1
ip netns exec "$cli" ping -c 1 -q "$SRV_IP" > /dev/null
gwmac=$(ip -n "$gw" -br link show lan0 | awk '{print $3}'); climac=$(ip -n "$cli" -br link show eth0 | awk '{print $3}')
python3 - "$WORK/udp.pcap" "$climac" "$gwmac" <<'PY'
import struct, sys
path, src, dst = sys.argv[1:]
mac = lambda m: bytes(int(x, 16) for x in m.split(":"))
def frame(sport):
    payload = b"x" * 172
    udp = struct.pack("!HHHH", sport, 9, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes([10, 0, 1, 2]), bytes([10, 0, 2, 2]))
    s = sum(struct.unpack("!10H", ip)); s = (s & 0xffff) + (s >> 16); s = ~(s + (s >> 16)) & 0xffff
    ip = ip[:10] + struct.pack("!H", s) + ip[12:]
    return mac(dst) + mac(src) + b"\x08\x00" + ip + udp
with open(path, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i in range(1000):
        p = frame(40000 + i % 50)
        f.write(struct.pack("<IIII", 0, i, len(p), len(p)) + p)
PY
ip netns exec "$srv" nft -f - <<'NFT'
table ip it_drop {
	chain in { type filter hook input priority 0; udp dport 9 counter drop; }
}
NFT
F=/var/log/wnc-gw/features
lines() { cat "$F/$1.jsonl" "$F/$1.jsonl.1" 2> /dev/null | wc -l; }
cpu() { awk '{ s += $1 } END { print s }' /proc/$GW_PID/task/*/schedstat; }
printf '%8s %9s %10s %9s %9s %9s %8s %8s %9s\n' rate sent written list_p50 list_max no_answer map_reads gw_cpu% drain_s
for rate in ${RATES:-2000 5000 10000 20000}; do
	r0=$(lines ring_first); m0=$(lines map_second); c0=$(cpu); t0=$(date +%s%3N)
	ip netns exec "$cli" tcpreplay -q -i eth0 --timer=nano --pps="$rate" --loop=$((rate * ${SECS:-10} / 1000)) "$WORK/udp.pcap" > "$WORK/replay.txt" 2>&1 &
	replay=$!
	: > "$WORK/probe.txt"; dstate=0
	while kill -0 "$replay" 2> /dev/null; do
		a=$(date +%s%3N)
		read -r _ _ st _ < <(sed 's/([^)]*)/x/' /proc/$GW_PID/stat); [ "$st" = D ] && dstate=$((dstate + 1))
		if gw "$B" trust list > /dev/null 2>&1; then echo "$(($(date +%s%3N) - a))" >> "$WORK/probe.txt"; else echo "fail $(($(date +%s%3N) - a))" >> "$WORK/probe.txt"; fi
		sleep 0.3
	done
	t1=$(date +%s%3N); c1=$(cpu)
	# How long until the loop answers again and the ring buffer is empty.
	d0=$(date +%s%3N); prev=-1
	while :; do
		now=$(lines ring_first)
		[ "$now" = "$prev" ] && gw "$B" trust list > /dev/null 2>&1 && break
		prev=$now; sleep 0.5
		[ $(($(date +%s%3N) - d0)) -gt 120000 ] && break
	done
	drain=$(awk -v a="$d0" -v b="$(date +%s%3N)" 'BEGIN { printf "%.1f", (b - a) / 1000 }')
	sent=$(awk '/Actual:/ { print $2 }' "$WORK/replay.txt")
	ok=$(grep -v fail "$WORK/probe.txt" | sort -n); n=$(echo "$ok" | grep -c .)
	stats="$(echo "$ok" | sed -n "$(((n + 1) / 2))p") $(echo "$ok" | tail -1) $(grep -c fail "$WORK/probe.txt")"
	[ "$n" = 0 ] && stats="- - $(grep -c fail "$WORK/probe.txt")"
	printf '%8s %9s %10s %9s %9s %9s %8s %8s %9s\n' "$rate" "$sent" "$(($(lines ring_first) - r0))" $stats "$((($(lines map_second) - m0) / 5))" \
		"$(awk -v a="$c0" -v b="$c1" -v ms="$((t1 - t0))" 'BEGIN { printf "%.0f", (b - a) / 1e4 / ms }')" "$drain"
	echo "         probes that found wnc-gw in D state (waiting for the disk): $dstate of $(wc -l < "$WORK/probe.txt"); dirty $(awk '/^Dirty:/ {print int($2/1024)}' /proc/meminfo) MiB"
	sleep 2
done
python3 - "$WORK/gw.log" <<'PY'
import datetime, re, sys
sizes, maps = [], []
for line in open(sys.argv[1]):
    if "feature records written" not in line: continue
    ts = datetime.datetime.fromisoformat(line.split()[0].replace("Z", "+00:00"))
    n = int(re.search(r"records=(\d+)", line).group(1))
    (sizes if "ring_first" in line else maps).append((ts, n))
full = sum(1 for _, n in sizes if n >= 10000)
print(f"  ring batches: {len(sizes)}, of 10,000 records: {full}, median size {sorted(n for _, n in sizes)[len(sizes) // 2] if sizes else 0}")
gaps = [(b[0] - a[0]).total_seconds() for a, b in zip(maps, maps[1:])]
print(f"  map reads: {len(maps)}, longest gap {max(gaps) if gaps else 0:.1f} s")
PY
echo "  output directory: $(df -h /var/log/wnc-gw | tail -1 | awk '{print $1, $2}')"
gw_stop
