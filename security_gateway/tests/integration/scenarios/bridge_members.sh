#!/bin/bash
# REVIEW C9 (note.md §3): bridge mode trusts between LAN and WAN only, and the core program sends a
# trusted packet to the other one of the two. Here the bridge has a third port (dmz0, a host at
# 10.0.1.4): a connection from cli to that host must not be trusted, or its packets go out of wan0.
# doctor must also say so, and say when a port has hairpin on.
. "$(dirname "$0")/../lib.sh"
have_br_netfilter || { skip "bridge members: br_netfilter is not loaded (sudo modprobe br_netfilter on the host)"; exit $ksft_skip; }
bridge_topology
setup_ns dmz
veth "$gw" dmz0 "$dmz" eth0
ip -n "$gw" link set dmz0 master br0
ip -n "$dmz" addr add 10.0.1.4/24 dev eth0
ip netns exec "$srv" nft -f - <<'NFT'
table netdev it_count {
	chain in { type filter hook ingress device "eth0" priority 0; udp dport 33101 counter; }
}
NFT
mkdir -p "$WORK"; settings
gw "$B" -c "$WORK/setting.toml" doctor 2>&1 | grep -E "^(error|warning|note)\[" > "$WORK/findings.txt"
check "bridge members: doctor says the bridge has a port besides LAN and WAN" 'grep -q "dmz0" "$WORK/findings.txt"' "REVIEW C9"
ip -n "$gw" link set lan0 type bridge_slave hairpin on
gw "$B" -c "$WORK/setting.toml" doctor 2>&1 | grep -E "^(error|warning|note)\[" > "$WORK/findings.txt"
check "bridge members: doctor says a port has hairpin on" 'grep -qi "hairpin" "$WORK/findings.txt"' "REVIEW C9"
ip -n "$gw" link set lan0 type bridge_slave hairpin off

PROTECTION=ids gw_start || exit 1
serve_in "$dmz" udp 33101
send_from "$cli" 10.0.1.4 udp 33001 33101 300 0.02 > /dev/null
report=$(server_report udp 33101)
misdirected=$(ip netns exec "$srv" nft list chain netdev it_count in | awk '/counter packets/ { for (i = 1; i < NF; i++) if ($i == "packets") { print $(i + 1); exit } }')
gw_stop
got=$(json_field 'd.get("10.0.1.2:33001", {}).get("messages", 0)' "$report")
check "bridge members: the connection to the third port was not trusted" '! was_trusted 33001' "REVIEW C9"
check "bridge members: the host on the third port got all 300 datagrams" '[ "$got" = 300 ]' "REVIEW C9: it got $got"
check "bridge members: none of them left through wan0" '[ "$misdirected" = 0 ]' "REVIEW C9: $misdirected reached srv's interface"
exit $ret
