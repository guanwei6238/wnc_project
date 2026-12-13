#!/bin/bash
# NOTE O2: a feature program whose map is declared pinned by name (programs/pinned.o). aya pins it at
# /sys/fs/bpf/<map name> and reuses a pinned map of that name and shape.
. "$(dirname "$0")/../lib.sh"
routed_topology
# `ip netns exec` gives each command its own /sys, so the one bpffs a real host has at /sys/fs/bpf is
# kept at /it-bpffs and a wrapper around wnc-gw binds it there.
mkdir -p /it-bpffs "$WORK"
mountpoint -q /it-bpffs || mount -t bpf bpf /it-bpffs
rm -f /it-bpffs/PINNED
printf '#!/bin/sh\nmount --bind /it-bpffs /sys/fs/bpf\nexec /opt/sg/wnc-gw "$@"\n' > "$WORK/wnc-gw"
chmod +x "$WORK/wnc-gw"
B=$WORK/wnc-gw
feature() { printf '\n[[features]]\nname = "%s"\nprogram = "%s/programs/pinned.o"\nentry = "pins"\ndefinition = "%s/programs/pinned.json"\nhook = "%s"\n' "$1" "$IT" "$IT" "$2"; }
total() { # total FEATURE: packets over every key in the feature's last read
	python3 - "/var/log/wnc-gw/features/$1.jsonl" <<-'PY' 2> /dev/null
	import json, sys
	rows = [json.loads(line) for line in open(sys.argv[1])]
	print(sum(r["packets"] for r in rows if r["ts_ms"] == rows[-1]["ts_ms"]))
	PY
}

EXTRA_SETTINGS="$(feature kept_out tc-egress)"
settings
gw "$B" -c "$WORK/setting.toml" doctor 2>&1 | grep -E "^(error|warning|note)\[" > "$WORK/findings.txt"
check "pinned: doctor says that the feature's map is pinned" 'grep "\[G" "$WORK/findings.txt" | sed "s/\"PINNED\"//g" | grep -qi "pin"' "NOTE O2: findings about the feature: $(grep -o '\[G[0-9]*\]' "$WORK/findings.txt" | tr '\n' ' ')"
AUTO=false PROTECTION=ids gw_start || exit 1
serve udp 31101
send udp 31001 31101 50 0.02 > /dev/null
sleep 1.5
gw_stop
first=$(total kept_out)
check "pinned: test setup, the first run counted the flow's 100 packets" '[ "${first:-0}" -ge 100 ]' "$first packets; $(grep -E "G01[0-9]" "$WORK/gw.log" | cut -c29-200 | head -1)"
check "pinned: nothing of the feature is left in bpffs after run stops" '[ ! -e /it-bpffs/PINNED ]' "NOTE O2: /sys/fs/bpf/PINNED is still there"
KEEP_DIRS=1 AUTO=false PROTECTION=ids gw_start || exit 1
sleep 1.5
gw_stop
second=$(total kept_out)
check "pinned: a second run with no traffic does not read the first run's counts" '[ "${second:-0}" -lt "${first:-0}" ]' "NOTE O2: it read $second packets"

rm -f /it-bpffs/PINNED
EXTRA_SETTINGS="$(feature kept_out tc-egress)$(feature kept_in tc-ingress)"
AUTO=false PROTECTION=ids gw_start || exit 1
send udp 31002 31101 50 0.02 > /dev/null
sleep 1.5
gw_stop
out=$(total kept_out); in=$(total kept_in)
check "pinned: two features on the object count in their own maps" '[ "${out:-0}" -lt 150 ] && [ "${in:-0}" -lt 150 ]' "NOTE O2: 100 packets on each hook, kept_out read $out and kept_in $in from one shared map"
rm -f /it-bpffs/PINNED
server_report udp 31101 > /dev/null
exit $ret
