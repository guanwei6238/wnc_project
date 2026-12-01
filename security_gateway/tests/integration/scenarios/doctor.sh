#!/bin/bash
# REVIEW B11: wnc-gw doctor run while wnc-gw run is running must not report wnc-gw's own feature
# programs as errors. Two features from the check fixture: reads_tc on tc-ingress, reads_xdp on
# native XDP. doctor before run is the control: it must pass there for the check to mean anything.
. "$(dirname "$0")/../lib.sh"

routed_topology
EXTRA_SETTINGS="
[[features]]
name = \"tc_in\"
program = \"/fixture/fixture.o\"
entry = \"reads_tc\"
definition = \"$IT/fixture_flows.json\"
hook = \"tc-ingress\"

[[features]]
name = \"xdp_in\"
program = \"/fixture/fixture.o\"
entry = \"reads_xdp\"
definition = \"$IT/fixture_flows.json\"
hook = \"xdp\"
xdp_mode = \"native\""
mkdir -p "$WORK"
settings
if ! gw "$B" -c "$WORK/setting.toml" doctor > "$WORK/doctor-before.txt" 2>&1; then
	skip "doctor: doctor fails before run, so the check would not mean anything"
	grep -E "^error" "$WORK/doctor-before.txt"
	exit $ksft_skip
fi
PROTECTION=ids gw_start || exit 1
check "doctor: both feature programs are attached" '[ "$(grep -c "feature program attached" "$WORK/gw.log")" -ge 2 ]' "$(grep -E "G0[0-9]{2}" "$WORK/gw.log" | head -3)"
gw "$B" -c "$WORK/setting.toml" doctor > "$WORK/doctor-during.txt" 2>&1
status=$?
gw_stop
check "doctor: doctor passes while run is running" '[ "$status" = 0 ]' "REVIEW B11: $(grep -E "^(error|warning)\[(G015|D006)" "$WORK/doctor-during.txt" | tr '\n' ' ')"
exit $ret
