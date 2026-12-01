#!/bin/bash
# REVIEW A8: while a connection is trusted its packets skip conntrack. After the ttl ends, the
# connection must go on through conntrack normally (no INVALID packets) and be trusted again.
# The UDP stream timeout is cut to 5 s so the UDP entry times out during the trust, and the ttl to
# 10 s (the shortest allowed). A second run with nf_conntrack_tcp_be_liberal = 1 is the control: if the INVALID packets
# disappear there, TCP window tracking is the cause.
. "$(dirname "$0")/../lib.sh"

routed_topology
gw sysctl -qw net.netfilter.nf_conntrack_udp_timeout=3 net.netfilter.nf_conntrack_udp_timeout_stream=5
gw nft -f - <<'NFT'
table inet it_count {
	chain forward_count {
		type filter hook forward priority -200;
		ct state invalid counter
	}
}
NFT

run() { # run LABEL PORT_BASE
	local label=$1 p=$2 udp tcp sent_tcp invalid
	TTL=10 PROTECTION=ids gw_start || exit 1
	serve udp $((p + 101))
	serve tcp $((p + 102))
	send udp $((p + 1)) $((p + 101)) 1500 0.02 > /dev/null &
	local udp_sender=$!
	sent_tcp=$(send tcp $((p + 2)) $((p + 102)) 1500 0.02)
	wait "$udp_sender"
	udp=$(server_report udp $((p + 101)))
	tcp=$(server_report tcp $((p + 102)))
	invalid=$(nft_counter "$gw" inet it_count forward_count)
	gw_stop
	check "$label: udp flow was trusted again after the ttl" '[ "$(times_trusted $((p + 1)))" -ge 2 ]' "REVIEW A8: trusted $(times_trusted $((p + 1))) times"
	check "$label: udp flow arrived" '[ "$(json_field "d[\"10.0.1.2:$((p + 1))\"][\"messages\"]" "$udp")" = 1500 ]'
	check "$label: tcp stream was trusted again after the ttl" '[ "$(times_trusted $((p + 2)))" -ge 2 ]' "REVIEW A8: trusted $(times_trusted $((p + 2))) times"
	check "$label: no packet was INVALID to conntrack" '[ "$invalid" = 0 ]' "REVIEW A8: $invalid invalid"
	check "$label: tcp stream arrived intact" \
		'[ "$(json_field "d[\"sha256\"]" "$sent_tcp")" = "$(json_field "d[\"10.0.1.2:$((p + 2))\"][\"sha256\"]" "$tcp")" ]'
	gw nft reset rules table inet it_count > /dev/null
}

run "trust end" 23000
gw sysctl -qw net.netfilter.nf_conntrack_tcp_be_liberal=1
run "trust end, control be_liberal=1" 23500
exit $ret
