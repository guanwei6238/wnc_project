#!/bin/bash
# CPU per inspected packet on the Pi (1000 MHz, ids, nothing trusted): ET Open gw_corp, gw_corp + wnc.rules, wnc.rules alone, over benign traffic.
# Before: as live_pi.sh, and the .gw slices of tests/cpu_alloc in /out/trust. Usage: cost_pi.sh <out.kvl> <rounds> <rate...>
set -uo pipefail
D=$(cd "$(dirname "$0")" && pwd); out=$1 rounds=$2; shift 2; A=$D/../../cpu_alloc
PI=${PI:-wnc@10.254.254.2}; G="docker exec wnc-gen"; snap() { ssh "$PI" "sudo bash ~/cpu_alloc/alloc_pi.sh snap"; }
ssh "$PI" "sudo bash ~/cpu_alloc/alloc_pi.sh pause off" > /dev/null
for r in $(seq "$rounds"); do for rules in $([ $((r % 2)) = 1 ] && echo gw_corp gw_corp_wnc wnc || echo wnc gw_corp_wnc gw_corp); do
	ssh "$PI" "sudo PROTECTION=ids bash ~/ids_inline/planb_pi.sh start $rules 1 0" | tail -1
	rss=$(ssh "$PI" 'ps -o rss= -C Suricata-Main | head -1' | tr -d ' ')
	for s in C17_Benign I23_Benign_Final; do for pps in "$@"; do
		a=$(snap); $G tcpreplay -T nano -i "${LAN:-enx9c69d3241bd9}" -I "${WAN:-eno2.20}" -c /out/trust/$s.gw.cache --pps="$pps" /out/trust/$s.gw.pcap > "$out.replay" 2>&1; sleep 2; b=$(snap)
		python3 -I "$A/alloc.py" diff "$a" "$b" "$out.replay" workload=$rules slice=$s round=$r pps=$pps rss_kb=$rss | tee -a "$out" | grep -oE '(workload|slice|round|pps|actual_pps|us_per_pkt|cap_loss_pct|copy_loss_pct|sur_us_per_pkt|rss_kb|temp)=[^ ]*' | paste -sd' '
	done; done
	ssh "$PI" "sudo bash ~/ids_inline/planb_pi.sh stop" > /dev/null
done; done
ssh "$PI" "sudo bash ~/cpu_alloc/alloc_pi.sh pause on" > /dev/null
