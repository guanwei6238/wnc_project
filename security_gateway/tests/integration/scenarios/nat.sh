#!/bin/bash
# REVIEW A1, A2: routed with NAT on gw. srv has no route back to the LAN, so it must only ever see
# gw's WAN address (10.0.2.1); its rp_filter drops anything else. Flows are 300 messages long so
# that trust (1–2 s in) comes early enough to matter. A1: cli's flow is masqueraded on the way out;
# the tc backend cannot translate, so it must not trust it, and the ctmark backend (the kernel
# translates) must. A2: srv reaches a server in cli through a port forward (DNAT 10.0.2.1:PORT ->
# 10.0.1.2:PORT); Suricata sees the translated addresses, and its alert must keep the flow untrusted.
. "$(dirname "$0")/../lib.sh"

NO_RETURN_ROUTE=1 routed_topology
gw nft -f - <<'NFT'
table ip it_nat {
	chain post { type nat hook postrouting priority srcnat; oifname "wan0" masquerade; }
	chain pre {
		type nat hook prerouting priority dstnat;
		iifname "wan0" udp dport 21500-21599 dnat to 10.0.1.2
	}
}
NFT
ip netns exec "$srv" nft -f - <<'NFT'
table ip it_count {
	chain pre { type filter hook prerouting priority -300; ip saddr 10.0.1.0/24 counter; }
}
NFT

p=0
for backend in tc ctmark; do
	for protection in ids ips; do
		label="nat $backend $protection"
		BACKEND=$backend PROTECTION=$protection gw_start || exit 1
		serve udp $((21101 + p))
		send udp $((21001 + p)) $((21101 + p)) 300 0.02 > /dev/null
		masq=$(server_report udp $((21101 + p)))
		serve_in "$cli" udp $((21500 + p))
		send_from "$srv" 10.0.2.1 udp $((21400 + p)) $((21500 + p)) 300 0.02 2 WNC-ALERT-CANARY > /dev/null
		forwarded=$(server_report udp $((21500 + p)))
		untranslated=$(nft_counter "$srv" ip it_count pre)
		gw_stop
		got=$(json_field 'sum(v["messages"] for v in d.values())' "$masq")
		if [ $backend = tc ]; then
			check "$label: the masqueraded flow was not trusted" '! was_trusted $((21001 + p))' "REVIEW A1"
		else
			check "$label: the masqueraded flow was trusted" 'was_trusted $((21001 + p))'
		fi
		check "$label: srv got all 300 datagrams, all from 10.0.2.1" \
			'[ "$got" = 300 ] && [ "$(json_field "all(k.startswith(\"10.0.2.1:\") for k in d)" "$masq")" = True ]' "REVIEW A1: got $got: $masq"
		check "$label: no packet left gw with the LAN address" '[ "$untranslated" = 0 ]' "REVIEW A1: $untranslated packets from 10.0.1.0/24 reached srv"
		check "$label: alert canary through the port forward is in eve" '[ "$(alerts 9000001 $((21400 + p)))" -ge 1 ]'
		check "$label: port-forwarded flow with an alert was never trusted" '! was_trusted $((21400 + p))' "REVIEW A2"
		check "$label: the port-forwarded flow arrived" '[ "$(json_field "sum(v[\"messages\"] for v in d.values())" "$forwarded")" = 300 ]' "REVIEW A1, A2: $forwarded"
		ip netns exec "$srv" nft reset rules table ip it_count > /dev/null
		p=$((p + 10))
	done
done
exit $ret
