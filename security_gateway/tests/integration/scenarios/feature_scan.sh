#!/bin/bash
# A scan while ladder and flowend run: 5,000 new flows of one SYN a second for 20 s, more than the 65,536 records a
# map has. With the examples' "expire" no map may fill up and the flows of one packet are not written; without it
# (the control) the maps fill up (G016), which shows that the scan is large enough.
. "$(dirname "$0")/../lib.sh"
routed_topology
mkdir -p "$WORK"
F=/var/log/wnc-gw/features
cat > "$WORK/scan.py" <<'EOP'
import socket, struct, sys, time
rate, seconds, mac = int(sys.argv[1]), int(sys.argv[2]), bytes.fromhex(sys.argv[3].replace(":", ""))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(("eth0", 0x0800))
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, 6, 0, bytes((10, 0, 1, 2)), bytes((10, 0, 2, 2)))
c = sum(struct.unpack("!10H", ip)); c = (c & 0xffff) + (c >> 16); c = ~((c & 0xffff) + (c >> 16)) & 0xffff
head = mac + s.getsockname()[4] + b"\x08\x00" + ip[:10] + struct.pack("!H", c) + ip[12:]
start = time.monotonic()
for i in range(rate * seconds):
    s.send(head + struct.pack("!HHIIBBHHH", 20000 + i // 60000, 1 + i % 60000, 1, 0, 0x50, 2, 1024, 0, 0))
    if i % 50 == 49:
        time.sleep(max(0, start + (i + 1) / rate - time.monotonic()))
print(rate * seconds, round(time.monotonic() - start, 1))
EOP

run_scan() { # run_scan WHICH: the examples' "expire" kept, or taken out
	EXTRA_SETTINGS=""
	for n in ladder flowend; do
		"$B" features init "$WORK/$1.$n.json" --from "$n" > /dev/null || exit 1
		[ "$1" = kept ] || python3 - "$WORK/$1.$n.json" <<-'EOP'
			import json, sys
			d = json.load(open(sys.argv[1])); del d["expire"], d["expire_send"]; json.dump(d, open(sys.argv[1], "w"))
		EOP
		EXTRA_SETTINGS+=$(printf '\n[[features]]\nname = "%s"\nspec = "%s"\ninterval = 1\n.' "$n" "$WORK/$1.$n.json")
		EXTRA_SETTINGS=${EXTRA_SETTINGS%.}
	done
	rm -f "${F:?}"/ladder.jsonl "${F:?}"/flowend.jsonl
	settings
	AUTO=false PROTECTION=ids gw_start || { tail -20 "$WORK/gw.log"; exit 1; }
	mac=$(ip netns exec "$gw" cat /sys/class/net/lan0/address)
	sent=$(ip netns exec "$cli" python3 "$WORK/scan.py" 5000 20 "$mac")
	pid=$(pgrep -f "setting.toml run" | head -1)
	cpu=$(awk '{ print ($14 + $15) / 100 }' "/proc/$pid/stat"); rss=$(awk '/VmRSS/ { print $2 }' "/proc/$pid/status")
	full=$(grep -c G016 "$WORK/gw.log")
	echo "  INFO $1: sent, seconds: $sent; wnc-gw CPU $cpu s, RSS $rss KiB; G016 lines $full"
	gw_stop
	single=$(python3 -c 'import json, sys
n = 0
for l in open(sys.argv[1]):
    r = json.loads(l); n += r["fwd_pkts"] + r["bwd_pkts"] == 1 and r["reason_name"] == "expired" and 20000 <= r["sport"] < 20100
print(n)' "$F/flowend.jsonl" 2> /dev/null || echo 0)
}
run_scan kept
check "feature scan: with expire no map fills up" '[ "$full" = 0 ]' "$(grep G016 "$WORK/gw.log" | head -2)"
check "feature scan: no flow of one packet is written" '[ "$single" = 0 ]' "$single written"
run_scan none
check "feature scan: without expire the maps fill up (the control)" '[ "$full" -ge 1 ]' "no G016"
exit $ret
