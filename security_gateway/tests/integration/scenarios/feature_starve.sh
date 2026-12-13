#!/bin/bash
# NOTE O4: a ring buffer feature listed first whose records arrive faster than wnc-gw writes them
# (ping -f, about 130 kpps on veth, and 41 derived fields per record), and a map feature after it
# that is read every second. While the ring buffer is never empty, run's loop never waits, so
# nothing else in it runs: the map is not read, a `wnc-gw trust list` gets no answer, and alerts
# are not read. With a record that costs less (no derived fields), or at 26,000 records per
# second, wnc-gw keeps up and all three pass (2026-12-07).
. "$(dirname "$0")/../lib.sh"
routed_topology
EXTRA_SETTINGS="
[[features]]
name = \"ring_first\"
program = \"$IT/programs/ring.o\"
entry = \"emits\"
definition = \"$IT/programs/ring.json\"
hook = \"tc-egress\"

[[features]]
name = \"map_second\"
program = \"/fixture/fixture.o\"
entry = \"reads_tc\"
definition = \"$IT/fixture_flows.json\"
hook = \"tc-egress\"
interval = 1"
AUTO=false PROTECTION=ids gw_start || exit 1
check "feature starve: both feature programs are attached" '[ "$(grep -c "feature program attached" "$WORK/gw.log")" = 2 ]' "$(grep -E "G01[0-9]" "$WORK/gw.log" | head -2)"
ip netns exec "$cli" ping -i 0.2 -c 15 -q "$SRV_IP" > /dev/null
serve udp 32101
start=$(date +%s%3N)
ip netns exec "$cli" ping -f -w 15 -q "$SRV_IP" > /dev/null 2>&1 &
flood=$!
sleep 3
send udp 32001 32101 10 0.02 3 WNC-ALERT-CANARY > /dev/null
sleep 2
asked=$(date +%s%3N)
gw "$B" trust list > /dev/null 2>&1
answered=$(($(date +%s%3N) - asked))
wait "$flood"
end=$(date +%s%3N)
ip netns exec "$cli" ping -i 0.2 -c 15 -q "$SRV_IP" > /dev/null
sleep 12
gw_stop
reads=$(python3 - /var/log/wnc-gw/features/map_second.jsonl "$start" "$end" <<'PY'
import json, sys
start, end = int(sys.argv[2]), int(sys.argv[3])
times = sorted({json.loads(line)["ts_ms"] for line in open(sys.argv[1])})
during = [t for t in times if start < t <= end]
gap = max((b - a for a, b in zip(times, times[1:])), default=0) / 1000
print(len(during), f"{gap:.1f}")
PY
)
late=$(python3 - "$EVE" "$WORK/gw.log" <<'PY'
import datetime, json, sys
def when(text):
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00").replace("+0000", "+00:00"))
logged = [when(json.loads(l)["timestamp"]) for l in open(sys.argv[1]) if '"event_type":"alert"' in l and '"src_port":32001' in l]
seen = [when(l.split()[0]) for l in open(sys.argv[2]) if "suricata alert" in l and ":32001 -> " in l]
print(f"{(seen[0] - logged[0]).total_seconds():.1f}" if logged and seen else "none")
PY
)
check "feature starve: the map is read at least 12 times in the 15 s of the flood" '[ "${reads%% *}" -ge 12 ]' "NOTE O4: read ${reads%% *} times, longest gap ${reads##* } s"
check "feature starve: wnc-gw answers a trust list within 1 s during the flood" '[ "$answered" -le 1000 ]' "NOTE O4: after $answered ms (the client gives up after 5 s)"
check "feature starve: test setup, suricata alerted on the canary sent during the flood" '[ "$late" != none ]' "no alert in EVE, or wnc-gw never read it"
check "feature starve: wnc-gw reads an alert within 2 s of suricata logging it" '[ "$late" != none ] && [ "${late%.*}" -lt 2 ]' "NOTE O4: $late s later"
server_report udp 32101 > /dev/null
exit $ret
