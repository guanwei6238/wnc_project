#!/bin/bash
# NOTE T2: a rule with "threshold: type limit, track by_src, count 1" logs one alert per source.
# A second connection from that source that matches the rule leaves no alert in EVE, so wnc-gw
# does not know about it.
. "$(dirname "$0")/../lib.sh"
routed_topology
SURICATA_YAML=$IT/threshold.yaml PROTECTION=ids gw_start || exit 1
serve udp 25101; serve udp 25102
send udp 25001 25101 150 0.02 3 WNC-ALERT-CANARY > /dev/null
send udp 25002 25102 300 0.02 3 WNC-ALERT-CANARY > /dev/null
first=$(alerts 9000011 25001); second=$(alerts 9000011 25002)
gw_stop
check "threshold: the first flow that matches is not trusted" '! was_trusted 25001 && [ "$first" -ge 1 ]' "$first alerts"
check "threshold: the second flow from that source that matches is not trusted" '! was_trusted 25002' "NOTE T2: trusted, with $second alerts in EVE"
exit $ret
