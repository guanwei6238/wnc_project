#!/bin/bash
# NOTE T7: routed mode. 10.9.9.9 is reached through wan0 (srv) at first; while a flow to it runs,
# the route moves to dmz0. The kernel then sends the flow to the dmz. Trusted packets must follow,
# or the trust must end. Run once without trust as the control.
. "$(dirname "$0")/../lib.sh"
one() { # one AUTO SPORT: sets TRUSTED (yes/no before the change) and LEFT (packets through wan0 after it)
	local sport=$2 ns
	routed_topology
	add_dmz
	for ns in "$srv" "$dmz"; do
		ip -n "$ns" addr add 10.9.9.9/32 dev lo
		ip netns exec "$ns" nft -f - <<-'NFT'
		table ip it_count {
			chain pre { type filter hook prerouting priority -300; udp dport 26101 counter; }
		}
		NFT
	done
	ip -n "$gw" route add 10.9.9.9/32 via 10.0.2.2
	# The echo must come back from 10.9.9.9, or conntrack sees two connections.
	ip -n "$srv" route replace 10.0.1.0/24 via 10.0.2.1 src 10.9.9.9
	ip -n "$dmz" route replace default via 10.0.3.1 src 10.9.9.9
	AUTO=$1 PROTECTION=ids gw_start || exit 1
	serve_in "$srv" udp 26101
	ip netns exec "$dmz" python3 "$IT/traffic.py" serve udp 26101 "$WORK/dmz.json" 2> /dev/null &
	local dmz_server=$!
	sleep 0.5
	send_from "$cli" 10.9.9.9 udp "$sport" 26101 600 0.02 > /dev/null &
	local sender=$!
	sleep 5
	TRUSTED=no; was_trusted "$sport" && TRUSTED=yes
	local before=$(nft_counter "$srv" ip it_count pre)
	ip -n "$gw" route replace 10.9.9.9/32 via 10.0.3.2
	wait "$sender"
	LEFT=$(($(nft_counter "$srv" ip it_count pre) - before))
	DMZ=$(nft_counter "$dmz" ip it_count pre)
	server_report udp 26101 > /dev/null
	kill "$dmz_server" 2> /dev/null
	cleanup
}
one false 26001
check "route change: control, without trust every later packet goes to the dmz" '[ "$LEFT" -le 2 ] && [ "$DMZ" -ge 300 ]' "$LEFT through wan0, $DMZ to the dmz"
one true 26002
check "route change: test setup, the flow was trusted before the change" '[ "$TRUSTED" = yes ]'
check "route change: no trusted packet leaves through wan0 after the route moved to dmz0" '[ "$LEFT" -le 2 ]' "NOTE T7: $LEFT through wan0, $DMZ to the dmz"
exit $ret
