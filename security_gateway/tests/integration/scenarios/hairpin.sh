#!/bin/bash
# REVIEW C9 (note.md §3): hairpin on the LAN port. Two hosts sit behind lan0 on a segment that sends
# every frame up to the bridge (macvlan in VEPA mode), and lan0 has hairpin on, so the bridge
# forwards between them out of the port the frames came in on. That connection never crosses to
# WAN: it must not be trusted, or the core program sends its packets out of wan0.
. "$(dirname "$0")/../lib.sh"
have_br_netfilter || { skip "hairpin: br_netfilter is not loaded (sudo modprobe br_netfilter on the host)"; exit $ksft_skip; }
bridge_topology
setup_ns peer
ip -n "$cli" addr del 10.0.1.2/24 dev eth0
ip -n "$cli" link add link eth0 name mv0 type macvlan mode vepa
ip -n "$cli" link add link eth0 name mv1 type macvlan mode vepa
ip -n "$cli" link set mv1 netns "$peer"
ip -n "$cli" addr add 10.0.1.2/24 dev mv0; ip -n "$cli" link set mv0 up
ip -n "$peer" addr add 10.0.1.5/24 dev mv1; ip -n "$peer" link set mv1 up
ip -n "$gw" link set lan0 type bridge_slave hairpin on
ip netns exec "$srv" nft -f - <<'NFT'
table netdev it_count {
	chain in { type filter hook ingress device "eth0" priority 0; udp dport 34101 counter; }
}
NFT
PROTECTION=ids gw_start || exit 1
ip netns exec "$cli" ping -c 2 -W 1 -q 10.0.1.5 > /dev/null
check "hairpin: test setup, the two hosts behind lan0 reach each other through the bridge" '[ $? = 0 ]'
serve_in "$peer" udp 34101
send_from "$cli" 10.0.1.5 udp 34001 34101 300 0.02 > /dev/null
report=$(server_report udp 34101)
misdirected=$(ip netns exec "$srv" nft list chain netdev it_count in | awk '/counter packets/ { for (i = 1; i < NF; i++) if ($i == "packets") { print $(i + 1); exit } }')
gw_stop
got=$(json_field 'd.get("10.0.1.2:34001", {}).get("messages", 0)' "$report")
check "hairpin: the connection between the two LAN hosts was not trusted" '! was_trusted 34001' "REVIEW C9"
check "hairpin: the other LAN host got all 300 datagrams" '[ "$got" = 300 ]' "REVIEW C9: it got $got"
check "hairpin: none of them left through wan0" '[ "$misdirected" = 0 ]' "REVIEW C9: $misdirected reached srv's interface"
exit $ret
