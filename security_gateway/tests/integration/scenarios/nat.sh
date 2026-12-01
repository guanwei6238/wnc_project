#!/bin/bash
# REVIEW A1, A2: routed with NAT on gw. srv has no route back to the LAN, so it must only ever see
# gw's WAN address (10.0.2.1); its rp_filter drops anything else. Flows are 300 messages long so
# that trust (1–2 s in) comes early enough for the core to forward a good part of them. A1: cli's flow is masqueraded on the way out. A2: srv reaches a
# server in cli through a port forward (DNAT 10.0.2.1:21500 -> 10.0.1.2:21500; 21550 for ips).
. "$(dirname "$0")/../lib.sh"

NO_RETURN_ROUTE=1 routed_topology
gw nft -f - <<'NFT'
table ip it_nat {
	chain post { type nat hook postrouting priority srcnat; oifname "wan0" masquerade; }
	chain pre {
		type nat hook prerouting priority dstnat;
		iifname "wan0" udp dport 21500 dnat to 10.0.1.2:21500
		iifname "wan0" udp dport 21550 dnat to 10.0.1.2:21550
	}
}
NFT
ip netns exec "$srv" nft -f - <<'NFT'
table ip it_count {
	chain pre { type filter hook prerouting priority -300; ip saddr 10.0.1.0/24 counter; }
}
NFT

for protection in ids ips; do
	PROTECTION=$protection gw_start || exit 1
	p=$([ $protection = ids ] && echo 0 || echo 50)
	serve udp $((21101 + p))
	send udp $((21001 + p)) $((21101 + p)) 300 0.02 > /dev/null
	read -r masq_core _ <<< "$(trusted_packets udp "10.0.1.2:$((21001 + p))" "10.0.2.2:$((21101 + p))")"
	masq=$(server_report udp $((21101 + p)))
	serve_in "$cli" udp $((21500 + p))
	send_from "$srv" 10.0.2.1 udp $((21400 + p)) $((21500 + p)) 300 0.02 2 WNC-ALERT-CANARY > /dev/null
	forwarded=$(server_report udp $((21500 + p)))
	untranslated=$(nft_counter "$srv" ip it_count pre)
	gw_stop
	got=$(json_field 'sum(v["messages"] for v in d.values())' "$masq")
	check "nat $protection: masqueraded flow was trusted and the core forwarded part of it" '[ "${masq_core:-0}" -gt 0 ]' "core forwarded ${masq_core:-0}"
	check "nat $protection: srv got all 300 datagrams, all from 10.0.2.1" \
		'[ "$got" = 300 ] && [ "$(json_field "all(k.startswith(\"10.0.2.1:\") for k in d)" "$masq")" = True ]' "REVIEW A1: got $got: $masq"
	check "nat $protection: no packet left gw with the LAN address" '[ "$untranslated" = 0 ]' "REVIEW A1: $untranslated packets from 10.0.1.0/24 reached srv"
	check "nat $protection: alert canary through the port forward is in eve" '[ "$(alerts 9000001 $((21400 + p)))" -ge 1 ]'
	check "nat $protection: port-forwarded flow with an alert was never trusted" '! was_trusted $((21400 + p))' "REVIEW A2"
	check "nat $protection: the port-forwarded flow arrived" '[ "$(json_field "sum(v[\"messages\"] for v in d.values())" "$forwarded")" = 300 ]' "REVIEW A1, A2: $forwarded"
	ip netns exec "$srv" nft reset rules table ip it_count > /dev/null
done
exit $ret
