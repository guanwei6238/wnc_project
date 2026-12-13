#!/bin/bash
# NOTE S6: files and directories wnc-gw relies on that doctor's A001 does not look at: the rule
# file Suricata loads (owner nobody, mode 666), and the log directory (owner nobody), where nobody
# planted a symlink from a feature's output file to a file only root can write.
. "$(dirname "$0")/../lib.sh"
routed_topology
mkdir -p /etc/it-access "$WORK"
cp "$IT/canary.rules" /etc/it-access/canary.rules
printf '%%YAML 1.1\n---\ninclude: /etc/suricata/suricata.yaml\ndefault-rule-path: /etc/it-access\nrule-files:\n  - canary.rules\n' > /etc/it-access/suricata.yaml
chown nobody /etc/it-access/canary.rules; chmod 666 /etc/it-access/canary.rules
: > /etc/it-access/victim; chmod 600 /etc/it-access/victim
rm -rf /var/log/wnc-gw /run/wnc-gw
mkdir -p /var/log/wnc-gw/features
chown -R nobody /var/log/wnc-gw
runuser -u nobody -- ln -s /etc/it-access/victim /var/log/wnc-gw/features/tc_out.jsonl
EXTRA_SETTINGS="
[[features]]
name = \"tc_out\"
program = \"/fixture/fixture.o\"
entry = \"reads_tc\"
definition = \"$IT/fixture_flows.json\"
hook = \"tc-egress\""
SURICATA_YAML=/etc/it-access/suricata.yaml settings
gw "$B" -c "$WORK/setting.toml" doctor > "$WORK/doctor.txt" 2>&1
check "access: doctor warns that an account other than root can modify suricata's rule file" 'grep -q "A001.*canary.rules" "$WORK/doctor.txt"' "NOTE S6"
check "access: doctor warns that an account other than root owns the log directory" 'grep -q "A001.*/var/log/wnc-gw" "$WORK/doctor.txt"' "NOTE S6"
KEEP_DIRS=1 SURICATA_YAML=/etc/it-access/suricata.yaml PROTECTION=ids gw_start || exit 1
serve udp 29101
send udp 29001 29101 100 0.02 > /dev/null
sleep 2
gw_stop
check "access: run does not write feature records through a symlink another account planted" '[ ! -s /etc/it-access/victim ]' \
	"NOTE S6: root appended $(wc -l < /etc/it-access/victim) lines to a root-only file"
server_report udp 29101 > /dev/null
rm -rf /etc/it-access /var/log/wnc-gw
exit $ret
