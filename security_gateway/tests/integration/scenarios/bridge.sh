#!/bin/bash
# Baseline, bridge (ids and ips): the same checks as routed.sh with LAN and WAN in one bridge.
. "$(dirname "$0")/../lib.sh"
. "$IT/checks.sh"

have_br_netfilter || { skip "bridge: br_netfilter is not loaded on the host (sudo modprobe br_netfilter)"; exit $ksft_skip; }
bridge_topology
baseline bridge 24000
exit $ret
