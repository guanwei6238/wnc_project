#!/bin/bash
# REVIEW C1: something else deletes wnc-gw's nft table while it runs (nftables.service reloading a
# ruleset that starts with flush ruleset does this). wnc-gw must log it, and traffic after that
# must still be inspected.
. "$(dirname "$0")/../lib.sh"

routed_topology
PROTECTION=ids gw_start || exit 1
sleep 1
mark=$(wc -l < "$WORK/gw.log")
gw nft delete table inet wnc_gw
sleep 12
serve udp 25101
send udp 25001 25101 30 0.02 2 WNC-ALERT-CANARY > /dev/null
server_report udp 25101 > /dev/null
tail -n +$((mark + 1)) "$WORK/gw.log" > "$WORK/after.log"
gw_stop
check "table: deleting wnc-gw's table is logged within 12 s" 'grep -E " (WARN|ERROR) " "$WORK/after.log" | grep -qi table' "REVIEW C1"
check "table: traffic after the deletion is still inspected" '[ "$(alerts 9000001 25001)" -ge 1 ]' "REVIEW C1"
exit $ret
