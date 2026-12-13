#!/bin/bash
# NOTE F1, F2, F3: [[features]] combinations that doctor and run treat differently, or that do
# nothing without saying so. Only doctor and a short run; no traffic.
. "$(dirname "$0")/../lib.sh"
routed_topology
mkdir -p "$WORK"
sed 's/"FLOWS"/"LEGACY"/' "$IT/fixture_flows.json" > "$WORK/legacy.json"
feature() { # feature NAME PROGRAM ENTRY DEFINITION HOOK [EXTRA LINE]
	printf '\n[[features]]\nname = "%s"\nprogram = "%s"\nentry = "%s"\ndefinition = "%s"\nhook = "%s"\n%s\n' "$@"
}
findings() { gw "$B" -c "$WORK/setting.toml" doctor 2>&1 | grep -E "^(error|warning|note)\[" > "$WORK/findings.txt"; }

# F2: one XDP program, two maps. run loads it once for both features.
EXTRA_SETTINGS="$(feature a /fixture/fixture.o reads_xdp "$IT/fixture_flows.json" xdp)$(feature b /fixture/fixture.o reads_xdp "$WORK/legacy.json" xdp)"
settings; findings
check "features config: doctor accepts two features that share one XDP program" '! grep -q "^error\[G015\]" "$WORK/findings.txt"' "NOTE F2: $(grep "G015" "$WORK/findings.txt" | cut -c1-120)"

# F1: two features that read the same map of the same program. run loads the program twice.
EXTRA_SETTINGS="$(feature a /fixture/fixture.o reads_tc "$IT/fixture_flows.json" tc-egress)$(feature b /fixture/fixture.o reads_tc "$IT/fixture_flows.json" tc-egress)"
settings; findings
AUTO=false PROTECTION=ids gw_start || exit 1
gw_stop
ids=$(grep "feature program attached" "$WORK/gw.log" | sed -E 's/.*prog_id=([0-9]+).*/\1/' | sort -u | wc -l)
check "features config: two features on one map run one program, or doctor says the program runs twice" \
	'[ "$ids" = 1 ] || grep -qiE "twice|same map|two copies" "$WORK/findings.txt"' "NOTE F1: $ids programs attached, every packet counted in two maps; doctor says nothing"

# F3: interval on a ring buffer, which is read as records arrive.
EXTRA_SETTINGS="$(feature r "$IT/programs/ring.o" emits "$IT/programs/ring.json" tc-egress "interval = 3600")"
settings
gw "$B" -c "$WORK/setting.toml" doctor > "$WORK/doctor.txt" 2>&1
check "features config: doctor says that interval does not apply to a ring buffer" \
	'grep -E "^(error|warning|note)\[|C004" "$WORK/doctor.txt" | grep -qi "interval"' "NOTE F3: doctor prints \"$(grep -o "read every [0-9]* s" "$WORK/doctor.txt")\" and no finding"
exit $ret
