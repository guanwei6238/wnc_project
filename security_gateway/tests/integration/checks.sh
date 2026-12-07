#!/bin/bash
# Checks shared by the routed and bridge baselines; traffic goes from cli ($CLI_IP) to srv ($SRV_IP).
# A closed TCP connection leaves the trust map (FIN, RST), so TCP checks read the log, not `trust list`.
# Every check takes its own ports: conntrack entries outlive a wnc-gw restart, so a reused 5-tuple
# carries its history over.

conservation() { # conservation LABEL SPORT DPORT; stops wnc-gw
	local label=$1 sport=$2 dport=$3 sent server trusted m e o r ts tc
	serve udp "$dport"
	sent=$(send udp "$sport" "$dport" 200 0.02)
	trusted=$(trusted_packets udp "$CLI_IP:$sport" "$SRV_IP:$dport")
	server=$(server_report udp "$dport")
	gw_stop
	read -r o r <<< "${trusted:-0 0}"
	read -r ts tc <<< "$(suricata_packets udp "$sport" "$dport")"
	m=$(json_field "d['$CLI_IP:$sport']['messages']" "$server")
	e=$(( $(json_field 'd["echoed_bytes"]' "$sent") / 200 ))
	check "$label: udp flow was trusted" '[ "$o" -gt 0 ] && [ "$r" -gt 0 ]' "core forwarded $o / $r"
	check "$label: server got all 200 datagrams intact" \
		'[ "$m" = 200 ] && [ "$(json_field "d[\"sha256\"]" "$sent")" = "$(json_field "d[\"$CLI_IP:$sport\"][\"sha256\"]" "$server")" ]' "got $m"
	check "$label: to server, suricata + core = delivered" '[ $((ts + o)) = "$m" ]' "suricata $ts + core $o, delivered $m"
	check "$label: to client, suricata + core = delivered" '[ $((tc + r)) = "$e" ]' "suricata $tc + core $r, delivered $e"
}

tcp_stream() { # tcp_stream LABEL SPORT DPORT
	local label=$1 sport=$2 dport=$3 sent server
	serve tcp "$dport"
	sent=$(send tcp "$sport" "$dport" 500 0.01)
	server=$(server_report tcp "$dport")
	check "$label: tcp stream was trusted" 'was_trusted "$sport"'
	check "$label: tcp stream arrived intact" \
		'[ "$(json_field "d[\"sha256\"]" "$sent")" = "$(json_field "d[\"$CLI_IP:$sport\"][\"sha256\"]" "$server")" ]'
}

alert_canary() { # alert_canary LABEL SPORT DPORT; stops wnc-gw
	local label=$1 sport=$2 dport=$3 ts tc server
	serve udp "$dport"
	send udp "$sport" "$dport" 100 0.02 2 WNC-ALERT-CANARY > /dev/null
	server=$(server_report udp "$dport")
	gw_stop
	read -r ts tc <<< "$(suricata_packets udp "$sport" "$dport")"
	check "$label: alert canary is in eve" '[ "$(alerts 9000001 "$sport")" -ge 1 ]'
	check "$label: flow with an alert was never trusted" '! was_trusted "$sport"'
	check "$label: suricata saw every packet of it" '[ "$ts" = "$(json_field "d[\"$CLI_IP:$sport\"][\"messages\"]" "$server")" ]' "suricata $ts"
}

drop_canary() { # drop_canary LABEL SPORT DPORT (ips only)
	local label=$1 sport=$2 dport=$3 server
	serve udp "$dport"
	send udp "$sport" "$dport" 50 0.02 3 WNC-DROP-CANARY > /dev/null
	server=$(server_report udp "$dport")
	check "$label: drop canary did not reach the server" '[ "$(json_field "d.get(\"$CLI_IP:$sport\", {}).get(\"canaries\", [])" "$server")" = "[]" ]' "$server"
	check "$label: messages before the canary arrived" '[ "$(json_field "d[\"$CLI_IP:$sport\"][\"messages\"]" "$server")" -ge 3 ]'
}

# Ten connections that are already watched (3 messages, then quiet past min_age) send an alert
# canary and then enough traffic to be trusted, each 0.1 s after the previous one so that together
# they cover a whole check interval. Trust must wait until the alert is read.
alert_race() { # alert_race LABEL FIRST_SPORT DPORT; stops wnc-gw
	local label=$1 sport=$2 dport=$3 i trusted=""
	serve udp "$dport"
	for i in $(seq 0 9); do send udp $((sport + i)) "$dport" 3 0.02 > /dev/null & done
	wait $(jobs -p | tail -10)
	sleep 2.2
	for i in $(seq 0 9); do (sleep "0.$i"; send udp $((sport + i)) "$dport" 30 0.02 0 WNC-ALERT-CANARY > /dev/null) & done
	wait $(jobs -p | tail -10)
	server_report udp "$dport" > /dev/null
	gw_stop
	for i in $(seq 0 9); do was_trusted $((sport + i)) && trusted="$trusted $((sport + i))"; done
	check "$label: no connection is trusted between an alert and wnc-gw reading it" '[ -z "$trusted" ]' \
		"REVIEW A9: trusted after the canary:$trusted"
}

baseline() { # baseline LABEL PORT_BASE: every shared check, in ids and ips
	local p=$2
	PROTECTION=ids gw_start || return 1
	check "$1 ids: ping through gw" 'ip netns exec "$cli" ping -c1 -W1 "$SRV_IP" > /dev/null'
	tcp_stream "$1 ids" $((p + 1)) $((p + 101))
	conservation "$1 ids" $((p + 2)) $((p + 102))
	PROTECTION=ids gw_start || return 1
	alert_canary "$1 ids" $((p + 3)) $((p + 103))
	PROTECTION=ids gw_start || return 1
	alert_race "$1 ids" $((p + 10)) $((p + 110))
	PROTECTION=ips gw_start || return 1
	conservation "$1 ips" $((p + 1002)) $((p + 1102))
	PROTECTION=ips gw_start || return 1
	drop_canary "$1 ips" $((p + 1004)) $((p + 1104))
	alert_canary "$1 ips" $((p + 1003)) $((p + 1103))
	PROTECTION=ips gw_start || return 1
	alert_race "$1 ips" $((p + 1010)) $((p + 1110))
}
