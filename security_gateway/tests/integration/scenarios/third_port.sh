#!/bin/bash
# REVIEW A5: gw has a third network (dmz0, 10.0.3.0/24) that is neither LAN nor WAN. A connection
# from cli to the dmz must not be trusted, and none of its packets may leave through wan0.
. "$(dirname "$0")/../lib.sh"

routed_topology
add_dmz
ip netns exec "$srv" nft -f - <<'NFT'
table ip it_count {
	chain pre { type filter hook prerouting priority -300; ip daddr 10.0.3.0/24 counter; }
}
NFT

PROTECTION=ids gw_start || exit 1
serve_in "$dmz" udp 22101
send_from "$cli" 10.0.3.2 udp 22001 22101 200 0.02 > /dev/null
report=$(server_report udp 22101)
leaked=$(nft_counter "$srv" ip it_count pre)
gw_stop
check "third port: the connection to the dmz was not trusted" '! was_trusted 22001' "REVIEW A5"
check "third port: the dmz got all 200 datagrams" '[ "$(json_field "d[\"10.0.1.2:22001\"][\"messages\"]" "$report")" = 200 ]' "REVIEW A5: $report"
check "third port: no packet for the dmz left through wan0" '[ "$leaked" = 0 ]' "REVIEW A5: $leaked reached srv"
exit $ret
