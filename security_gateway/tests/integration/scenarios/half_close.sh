#!/bin/bash
# REVIEW A6: a FIN or RST ends the trust in both directions. After the client closes its side (FIN),
# the server goes on sending; those packets now go through the kernel and Suricata and must all
# arrive, the server's FIN too. Once both sides have closed, the connection is not in the trust map.
. "$(dirname "$0")/../lib.sh"

routed_topology

half_close() { # half_close LABEL SPORT DPORT
	local label=$1 sport=$2 dport=$3 got listed
	serve tcp "$dport" 100
	got=$(ip netns exec "$cli" python3 "$IT/traffic.py" halfclose "$SRV_IP" "$dport" "$sport" 200 0.02 100)
	sleep 1
	listed=$(trusted_packets tcp "$CLI_IP:$sport" "$SRV_IP:$dport")
	server_report tcp "$dport" > /dev/null
	check "$label: the connection was trusted" 'was_trusted "$sport"'
	check "$label: everything the server sent after the client's FIN arrived" \
		'[ "$(json_field "d[\"intact\"]" "$got")" = True ]' "$got"
	check "$label: the server's FIN arrived" '[ "$(json_field "d[\"server_closed\"]" "$got")" = True ]'
	check "$label: the closed connection is no longer trusted" '[ -z "$listed" ]' "REVIEW A6: still trusted: $listed"
}

PROTECTION=ids gw_start || exit 1
half_close "half close ids" 24001 24101
gw_stop
PROTECTION=ips gw_start || exit 1
half_close "half close ips" 24501 24601
gw_stop
exit $ret
