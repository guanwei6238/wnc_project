#!/bin/bash
# The live test in Docker: wnc-gw run + Suricata 8 with wnc.rules in a bridge between two namespaces, live_slices.py's pcaps replayed through it.
# Usage: live_docker.sh <slices dir> <out dir> <ids|ips> <HOME_NET> <sid...>       needs the musl debug build of wnc-gw; writes <out>/{fast.log,gw.log,replay.log}
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd); R=$D/../../../security_gateway; slices=$1 out=$2 prot=$3 home=$4; shift 4
mkdir -p "$out"; ext='!$HOME_NET'; [ "$home" = any ] && ext=any
printf '%%YAML 1.1\n---\ninclude: /etc/suricata/suricata.yaml\nvars:\n  address-groups:\n    HOME_NET: "%s"\n    EXTERNAL_NET: "%s"\n    HTTP_SERVERS: "$HOME_NET"\n    DNS_SERVERS: "$HOME_NET"\n    SMTP_SERVERS: "$HOME_NET"\n    SQL_SERVERS: "$HOME_NET"\n    TELNET_SERVERS: "$HOME_NET"\n    AIM_SERVERS: "$EXTERNAL_NET"\n    DC_SERVERS: "$HOME_NET"\n    DNP3_SERVER: "$HOME_NET"\n    DNP3_CLIENT: "$HOME_NET"\n    MODBUS_CLIENT: "$HOME_NET"\n    MODBUS_SERVER: "$HOME_NET"\n    ENIP_CLIENT: "$HOME_NET"\n    ENIP_SERVER: "$HOME_NET"\ndefault-rule-path: /wnc\nrule-files:\n  - wnc.rules\n' "$home" "$ext" > "$out/s.yaml"
# inside networks: HOME_NET, or with "any" every inside address in the slices
if [ "$home" = any ]; then for s in "$@"; do python3 -I "$D/live_replay.py" --inside "$slices/$s.pcap"; done | sort -u > "$out/lan"; else tr -d '[]' <<< "$home" | tr , '\n' > "$out/lan"; fi
docker run --rm --privileged --entrypoint bash -v "$R/target/x86_64-unknown-linux-musl/debug:/opt/sg:ro" -v "$R/tests/integration:/it:ro" -v /lib/modules:/lib/modules:ro \
	-v "$D:/wnc:ro" -v "$slices:/slices:ro" -v "$out:/out" wnc-lab-gw:latest -c '
	. /it/lib.sh; prot=$1; shift
	routed_topology; PROTECTION=$prot AUTO=false SURICATA_YAML=/out/s.yaml
	# routed, because bridge mode needs br_netfilter on the host; the sender owns both ends and the next hops are its fixed MACs
	ip -n $srv link set eth0 down; ip -n $srv link set eth0 netns $cli name eth1
	ip netns exec $cli sysctl -qw net.ipv4.conf.all.arp_ignore=8 net.ipv4.icmp_echo_ignore_all=1 net.ipv6.conf.all.disable_ipv6=1
	ip -n $cli addr flush dev eth0; ip -n $cli addr flush dev eth1; ip -n $cli link set eth1 up
	ip -n $gw link set lan0 down; ip -n $gw link set wan0 down
	ip -n $gw link set lan0 address 02:00:00:00:00:02; ip -n $gw link set wan0 address 02:00:00:00:00:01; ip -n $gw link set lan0 up; ip -n $gw link set wan0 up
	gw sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.lan0.rp_filter=0 net.ipv4.conf.wan0.rp_filter=0 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.lan0.send_redirects=0 net.ipv4.conf.wan0.send_redirects=0
	ip -n $gw neigh replace 10.0.1.2 lladdr 02:00:00:00:00:01 dev lan0 nud permanent; ip -n $gw neigh replace 10.0.2.2 lladdr 02:00:00:00:00:02 dev wan0 nud permanent
	ip -n $gw route replace default via 10.0.2.2 dev wan0; for n in $(cat /out/lan); do ip -n $gw route add $n via 10.0.1.2 dev lan0; done
	mkdir -p $WORK; gw_start || exit 1
	f=(); for s in "$@"; do f+=(/slices/$s.pcap); done
	ip netns exec $cli python3 -I /wnc/live_replay.py eth0 eth1 2 5000 "${f[@]}" > /out/replay.log 2>&1
	sleep 3; cp /var/log/wnc-gw/suricata/eve.json /out/eve.json; gw nft list table inet wnc_gw > /out/nft.txt; cp $WORK/gw.log /out/gw.log; gw_stop; cp /var/log/wnc-gw/suricata/stats.log /out/ 2>/dev/null; chown -R 1000:1000 /out' _ "$prot" "$@" > "$out/run.log" 2>&1
