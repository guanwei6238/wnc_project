#!/bin/bash
# REVIEW C3: in bridge mode, VLAN-tagged frames must go through nft and Suricata like untagged ones.
# cli and srv talk over VLAN 100 (10.0.100.0/24) through the bridge, which does not filter VLANs.
. "$(dirname "$0")/../lib.sh"

have_br_netfilter || { skip "vlan: br_netfilter is not loaded on the host (sudo modprobe br_netfilter)"; exit $ksft_skip; }
bridge_topology
for ns in "$cli:10.0.100.2" "$srv:10.0.100.3"; do
	ip -n "${ns%%:*}" link add link eth0 name eth0.100 type vlan id 100
	ip -n "${ns%%:*}" addr add "${ns#*:}/24" dev eth0.100
	ip -n "${ns%%:*}" link set eth0.100 up
done

# The last run sets bridge-nf-filter-vlan-tagged = 1 in gw: the control for the cause.
for run in ids ips "ids control"; do
	protection=${run%% *}
	label="vlan $run"
	[ "$run" = "ids control" ] && { gw sysctl -qw net.bridge.bridge-nf-filter-vlan-tagged=1; label="vlan ids, control bridge-nf-filter-vlan-tagged=1"; }
	PROTECTION=$protection gw_start || exit 1
	serve udp 26101
	send_from "$cli" 10.0.100.3 udp 26001 26101 50 0.02 2 WNC-ALERT-CANARY > /dev/null
	serve udp 26102
	send_from "$cli" 10.0.100.3 udp 26002 26102 50 0.02 2 WNC-DROP-CANARY > /dev/null
	alerted=$(server_report udp 26101)
	dropped=$(server_report udp 26102)
	gw_stop
	check "$label: the tagged traffic got through" '[ "$(json_field "d[\"10.0.100.2:26001\"][\"messages\"]" "$alerted")" = 50 ]'
	check "$label: alert canary in a tagged frame is in eve" '[ "$(alerts 9000001 26001)" -ge 1 ]' "REVIEW C3"
	if [ "$protection" = ips ]; then
		check "vlan ips: drop canary in a tagged frame did not reach the server" \
			'[ "$(json_field "d.get(\"10.0.100.2:26002\", {}).get(\"canaries\", [])" "$dropped")" = "[]" ]' "REVIEW C3"
	fi
done
exit $ret
