#!/bin/bash
# Feature specs (DECISIONS.md §26): two specs started with `features init --from` (perpacket's ring
# and timewindow's table) run in the core program; UDP traffic shows up in both outputs, doctor
# lists them, and they stop cleanly with wnc-gw.
. "$(dirname "$0")/../lib.sh"
routed_topology
mkdir -p "$WORK"
"$B" features init "$WORK/pp.json" --from perpacket > /dev/null || exit 1
"$B" features init "$WORK/tw.json" --from timewindow > /dev/null || exit 1
EXTRA_SETTINGS=$(printf '\n[[features]]\nname = "pp"\nspec = "%s"\n\n[[features]]\nname = "tw"\nspec = "%s"\ninterval = 1\n' "$WORK/pp.json" "$WORK/tw.json")
settings
gw "$B" -c "$WORK/setting.toml" doctor > "$WORK/doctor.txt" 2>&1
doctor_exit=$?
check "feature spec: doctor passes and lists both specs" \
	'[ "$doctor_exit" = 0 ] && grep -q "^feature spec pp:" "$WORK/doctor.txt" && grep -q "^feature spec tw:" "$WORK/doctor.txt"' \
	"doctor exited $doctor_exit: $(grep -E '^(error|feature spec)' "$WORK/doctor.txt" | head -3)"

AUTO=false PROTECTION=ids gw_start || exit 1
serve udp 7300
send udp 41300 7300 200 0.005 > /dev/null
sleep 2.5
server_report udp 7300 > /dev/null
gw_stop
F=/var/log/wnc-gw/features
check "feature spec: both start in the core program" '[ "$(grep -c "feature spec started in the core ebpf program" "$WORK/gw.log")" = 2 ]' \
	"$(grep -E "feature spec|G011" "$WORK/gw.log" | head -3)"
from_cli=$(grep -c "\"saddr\":\"$CLI_IP\"" "$F/pp.jsonl" 2>/dev/null)
check "feature spec: the ring has a record for each packet from the client" '[ "${from_cli:-0}" -ge 200 ]' "$from_cli records from $CLI_IP in pp.jsonl"
total=$(grep "\"saddr\":\"$CLI_IP\"" "$F/tw.jsonl" 2>/dev/null | grep '"kind_name":"total"' | tail -1)
pkts=$(json_field 'd["pkts"]' "${total:-{\}}" 2>/dev/null)
check "feature spec: the table counts the client's packets, with each group named" '[ "${pkts:-0}" -ge 200 ]' "last total line: ${total:-none}"
check "feature spec: both stop with wnc-gw" '[ "$(grep -cE "feature program detached feature=\"(pp|tw)\"" "$WORK/gw.log")" = 2 ]' \
	"$(grep "detached" "$WORK/gw.log" | head -3)"
check "feature spec: no error in the log" '! grep -E " ERROR " "$WORK/gw.log" | grep -q .' "$(grep " ERROR " "$WORK/gw.log" | head -2)"
exit $ret
