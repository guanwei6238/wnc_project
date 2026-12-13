#!/bin/bash
# NOTE S5: when_unavailable = "drop" asks for no forwarding without inspection. What a flow with an
# alert canary does after wnc-gw exits on SIGINT, and after SIGKILL (which leaves the table).
. "$(dirname "$0")/../lib.sh"
routed_topology
port=27000
for prot in ids ips; do
	port=$((port + 10))
	SURICATA_EXTRA='when_unavailable = "drop"' PROTECTION=$prot AUTO=false gw_start || exit 1
	serve udp $((port + 100))
	running=$(echoed "$(send udp $port $((port + 100)) 20 0.02)")
	check "exit ($prot): test setup, traffic passes while wnc-gw runs" '[ "$running" = 20 ]' "$running of 20"
	gw_stop
	passed=$(echoed "$(send udp $((port + 1)) $((port + 100)) 20 0.02 3 WNC-ALERT-CANARY)")
	check "exit ($prot): nothing is forwarded uninspected after SIGINT" '[ "$passed" = 0 ]' \
		"NOTE S5: $passed of 20 forwarded, $(alerts 9000001 $((port + 1))) alerts"
	SURICATA_EXTRA='when_unavailable = "drop"' PROTECTION=$prot AUTO=false gw_start || exit 1
	kill -KILL "$GW_PID"; wait "$GW_PID" 2> /dev/null; GW_PID=""
	sleep 2
	passed=$(echoed "$(send udp $((port + 2)) $((port + 100)) 20 0.02 3 WNC-ALERT-CANARY)")
	left=$(gw nft list chain inet wnc_gw ids 2> /dev/null | grep -E "queue|log|drop|accept" | tr -s ' \t' ' ')
	check "exit ($prot): nothing is forwarded uninspected after SIGKILL" '[ "$passed" = 0 ]' \
		"NOTE S5: $passed of 20 forwarded, $(alerts 9000001 $((port + 2))) alerts; table left with:$left"
	gw nft delete table inet wnc_gw 2> /dev/null
	server_report udp $((port + 100)) > /dev/null
done
exit $ret
