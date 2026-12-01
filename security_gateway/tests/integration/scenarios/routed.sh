#!/bin/bash
# Baseline, routed (ids and ips): trust, packet conservation, intact payloads, alert and drop
# canaries, and the race between an alert and a trust decision (checks.sh).
. "$(dirname "$0")/../lib.sh"
. "$IT/checks.sh"

routed_topology
baseline routed 20000
exit $ret
