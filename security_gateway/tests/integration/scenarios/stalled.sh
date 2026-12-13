#!/bin/bash
# NOTE T1: automatic trust counts a connection's packets with conntrack, not what Suricata saw.
# Suricata is stopped with SIGSTOP, as when it falls far behind; wnc-gw still has a live child.
# (a) A flow with an alert canary sent while it is stopped. (b) The same after an ICMP flood has
# filled Suricata's NFLOG buffer, so the canary's copy is dropped and never inspected.
. "$(dirname "$0")/../lib.sh"
routed_topology
PROTECTION=ids gw_start || exit 1
pid=$(suricata_pid)
serve udp 24101; serve udp 24102; serve udp 24103
send udp 24001 24101 150 0.02 3 WNC-ALERT-CANARY > /dev/null
check "stalled: control, with suricata running the canary flow is not trusted" '! was_trusted 24001 && [ "$(alerts 9000001 24001)" -ge 1 ]'

kill -STOP "$pid"
send udp 24002 24102 300 0.02 3 WNC-ALERT-CANARY > /dev/null
trusted=no; was_trusted 24002 && trusted=yes
kill -CONT "$pid"; sleep 3
check "stalled: a flow with an alert canary is not trusted while suricata is stopped" '[ "$trusted" = no ]' \
	"NOTE T1: trusted; after suricata resumed, alerts $(alerts 9000001 24002), revoked $(grep -c "trust revoked.*:24002 -> " "$WORK/gw.log")"

kill -STOP "$pid"
ip netns exec "$cli" ping -f -c 30000 -s 1400 -q "$SRV_IP" > /dev/null 2>&1
sleep 11
send udp 24003 24103 300 0.02 3 WNC-ALERT-CANARY > /dev/null
trusted=no; was_trusted 24003 && trusted=yes
kill -CONT "$pid"; sleep 4
missed=$(grep -c "suricata missed packet copies" "$WORK/gw.log")
check "stalled: test setup, wnc-gw logged that suricata missed copies" '[ "$missed" -ge 1 ]'
check "stalled: a flow with an alert canary is not trusted while suricata's copies are dropped" '[ "$trusted" = no ]' \
	"NOTE T1: trusted; after suricata resumed, alerts $(alerts 9000001 24003), revoked $(grep -c "trust revoked.*:24003 -> " "$WORK/gw.log")"
gw_stop
exit $ret
