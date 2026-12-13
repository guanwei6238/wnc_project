#!/bin/bash
# NOTE S3: ttl = 10 with check_interval = 20, both inside the config's bounds. The log's time from
# "connection trusted" to "trust expired" must not be longer than the ttl.
. "$(dirname "$0")/../lib.sh"
routed_topology
TTL=10 CHECK_INTERVAL=20 PROTECTION=ids gw_start || exit 1
serve udp 28101
send udp 28001 28101 800 0.1 > /dev/null
gw_stop
lasted=$(python3 - "$WORK/gw.log" <<'PY'
import datetime, sys
times = {"connection trusted": [], "trust expired": []}
for line in open(sys.argv[1]):
    if ":28001 -> " in line:
        for text in times:
            if text in line:
                times[text].append(datetime.datetime.fromisoformat(line.split()[0].replace("Z", "+00:00")))
print(" ".join(f"{(e - s).total_seconds():.1f}" for s, e in zip(times["connection trusted"], times["trust expired"])))
PY
)
check "ttl: test setup, the flow was trusted and the trust expired" '[ -n "$lasted" ]'
check "ttl: a trust lasts no longer than its ttl of 10 s" '( for s in $lasted; do [ "${s%.*}" -le 10 ] || exit 1; done )' "NOTE S3: lasted $lasted s"
exit $ret
