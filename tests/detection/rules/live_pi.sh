#!/bin/bash
# The live test on the Pi: live_slices.py's pcaps go laptop -> Pi eth0/eth1.20 (bridge) -> laptop, inspected by wnc-gw run + Suricata 8 with ET Open gw_corp and wnc.rules.
# Before: Pi in lab mode, suricata.service stopped, planb_pi.sh up, /tmp/wncgw/{wnc-gw,wnc.rules,m/suricata-gw_corp_wnc.yaml}; laptop planb_run.sh setup
# RULES=wnc: wnc.rules alone. Usage: live_pi.sh <slices dir> <out dir> <ids|ips> <HOME_NET> <sid...>
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd); slices=$1 out=$2 prot=$3 home=$4; shift 4
PI=${PI:-wnc@10.254.254.2} LAN=${LAN:-enx9c69d3241bd9} WAN=${WAN:-eno2.20}
mkdir -p "$out"; ext='!$HOME_NET'; [ "$home" = any ] && ext=any
ssh "$PI" "sed -E 's|^    HOME_NET: .*|    HOME_NET: \"$home\"|; s|^    EXTERNAL_NET: .*|    EXTERNAL_NET: \"$ext\"|' /tmp/wncgw/m/suricata-${RULES:-gw_corp_wnc}.yaml > /tmp/wncgw/m/suricata-live.yaml
	sudo PROTECTION=$prot bash ~/ids_inline/planb_pi.sh start live 1 0; sudo bash ~/ids_inline/planb_pi.sh counters" > "$out/before.txt"
tar -C "$slices" -cf - "${@/%/.pcap}" | docker exec -i wnc-gen sh -c 'rm -rf /tmp/live && mkdir -p /tmp/live && tar -C /tmp/live -xf -'
docker exec -i wnc-gen sh -c 'cat > /tmp/live/r.py' < "$D/live_replay.py"
docker exec wnc-gen python3 -I /tmp/live/r.py "$LAN" "$WAN" 2 "${PPS:-5000}" $(printf "/tmp/live/%s.pcap " "$@") 2>&1 | cat > "$out/replay.log" || true
sleep 3
ssh "$PI" 'sudo bash ~/ids_inline/planb_pi.sh counters' > "$out/after.txt"
ssh "$PI" 'sudo cat /var/log/wnc-gw/suricata/eve.json' | grep '"event_type":"alert"' > "$out/eve.json" || true
ssh "$PI" 'sudo cat /tmp/wncgw/planb/run.log' > "$out/gw.log"
ssh "$PI" 'sudo bash ~/ids_inline/planb_pi.sh stop' > "$out/stop.txt"
docker exec wnc-gen rm -rf /tmp/live
