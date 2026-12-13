#!/bin/bash
# NOTE S1: [suricata] queue and group accept any range up to 0-65535. Each queue or group is one
# Suricata thread: 64 need about 300 MiB, and with 256 Suricata's stream pool does not fit its
# default memcap, so it exits and is restarted for ever. Takes about 2 minutes.
. "$(dirname "$0")/../lib.sh"
routed_topology
for item in ips:queue:0-63 ips:queue:0-255 ids:group:10-265; do
	IFS=: read -r prot key range <<< "$item"
	ready=no
	SURICATA_EXTRA="$key = \"$range\"" PROTECTION=$prot AUTO=false gw_start > /dev/null 2>&1 && ready=yes
	pid=$(grep "suricata started" "$WORK/gw.log" | tail -1 | sed -E 's/.*pid=([0-9]+).*/\1/')
	rss=$(awk '/VmRSS/ { print int($2 / 1024) }' "/proc/$pid/status" 2> /dev/null)
	check "wide range: suricata inspects with $key = \"$range\", or the config is refused" '[ "$ready" = yes ] || grep -q "code=C0" "$WORK/gw.log"' \
		"NOTE S1: suricata started $(grep -c "suricata started" "$WORK/gw.log") times and exited $(grep -c "suricata exited" "$WORK/gw.log") times in 60 s"
	[ "$ready" = yes ] && echo "       suricata: ${rss:-?} MiB, $(ls "/proc/$pid/task" 2> /dev/null | wc -l) threads"
	gw_stop
done
exit $ret
