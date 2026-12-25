#!/bin/bash
# Feature specs that keep an open record per flow or per window, and the connection records
# (DECISIONS.md §26): first the example specs ladder, window, flowend and connend together in the core
# program over a TCP connection that closes, then one whose flows expire and one whose map is full.
. "$(dirname "$0")/../lib.sh"
routed_topology
mkdir -p "$WORK"
for n in ladder window flowend connend; do
	"$B" features init "$WORK/$n.json" --from "$n" > /dev/null || exit 1
	EXTRA_SETTINGS+=$(printf '\n[[features]]\nname = "%s"\nspec = "%s"\ninterval = 1\n.' "$n" "$WORK/$n.json")
	EXTRA_SETTINGS=${EXTRA_SETTINGS%.}
done
settings
gw "$B" -c "$WORK/setting.toml" doctor > "$WORK/doctor.txt" 2>&1
doctor_exit=$?
check "feature records: doctor passes and lists the four specs" '[ "$doctor_exit" = 0 ] && [ "$(grep -c "^feature spec " "$WORK/doctor.txt")" = 4 ]' \
	"doctor exited $doctor_exit: $(grep -E '^(error|feature spec)' "$WORK/doctor.txt" | head -8)"

AUTO=false PROTECTION=ids gw_start || { tail -20 "$WORK/gw.log"; exit 1; }
serve tcp 7301
send tcp 41310 7301 40 0.005 > /dev/null
# Zeek's tcp_close_delay is 5 s: connend writes the connection after it.
sleep 7.5
server_report tcp 7301 > /dev/null
gw_stop
F=/var/log/wnc-gw/features
check "feature records: all four start in the core program" '[ "$(grep -c "feature spec started in the core ebpf program" "$WORK/gw.log")" = 4 ]' \
	"$(grep -E "feature spec|G011" "$WORK/gw.log" | head -3)"
python3 - "$F" > "$WORK/records.txt" <<'EOP'
import json, sys
def rows(name):
    try: return [json.loads(l) for l in open(f"{sys.argv[1]}/{name}.jsonl")]
    except FileNotFoundError: return []
def port(r): return {r.get("sport"), r.get("dport")}
ladder = sorted(r["pkts"] for r in rows("ladder") if port(r) == {41310, 7301})
print("ladder", ladder == [2 ** i for i in range(1, len(ladder) + 1)] and len(ladder) >= 5, ladder)
w = rows("window")
print("window", bool(w) and all(r["packets"] == 10 for r in w if r["reason"] != 0) and [r["seq"] for r in w] == list(range(len(w))), len(w), "windows")
fe = [r for r in rows("flowend") if 41310 in {v for v in r.values() if isinstance(v, int)}]
print("flowend", any(r["reason_name"] == "fin" for r in fe), [r.get("reason_name") for r in fe])
c = [r for r in rows("connend") if {v for v in r.values() if isinstance(v, int)} >= {41310, 7301}]
print("connend", len(c) == 1 and c[0].get("conn_state") == "SF", c[:1])
EOP
for n in ladder window flowend connend; do
	line=$(grep "^$n " "$WORK/records.txt")
	check "feature records: $n wrote the records it should" '[[ $line == "$n True"* ]]' "$(cut -c1-400 <<< "$line")"
done
check "feature records: no warning about a full map and no error" '! grep -E " ERROR |G016" "$WORK/gw.log" | grep -q .' "$(grep -E " ERROR |G016" "$WORK/gw.log" | head -2)"

# A flow that ends by itself after 1 s without packets, and a map of 2 records that never end.
cat > "$WORK/quiet.json" <<-'EOS'
	{"record": {"key": "flow"}, "when": {"op": "eq", "args": ["ip.proto", 17]},
	 "value": [{"name": "pkts", "add": 1}, {"name": "dport", "max": "l4.dst_port"}, {"name": "last_ns", "last": "time.ns"}],
	 "expire": {"op": "add", "args": ["last_ns", 1000000000]}}
EOS
cat > "$WORK/tiny.json" <<-'EOS'
	{"record": {"key": "flow", "entries": 2}, "when": {"op": "eq", "args": ["ip.proto", 17]}, "value": [{"name": "pkts", "add": 1}],
	 "end": [{"name": "never", "when": 0, "then": "remove"}]}
EOS
EXTRA_SETTINGS=""
for n in quiet tiny; do
	EXTRA_SETTINGS+=$(printf '\n[[features]]\nname = "%s"\nspec = "%s"\ninterval = 1\n.' "$n" "$WORK/$n.json")
	EXTRA_SETTINGS=${EXTRA_SETTINGS%.}
done
settings
AUTO=false PROTECTION=ids gw_start || { tail -20 "$WORK/gw.log"; exit 1; }
serve udp 7300
for port in 41300 41301 41302 41303; do send udp "$port" 7300 10 0.005 > /dev/null; done
sleep 3.5
server_report udp 7300 > /dev/null
quiet=$(python3 -c 'import json,sys
r = [json.loads(l) for l in open(sys.argv[1])]
print(sorted((x["pkts"], x["reason_name"]) for x in r))' "$F/quiet.jsonl" 2>&1)
check "feature records: each quiet flow is written once, before wnc-gw stops" "[ \"\$quiet\" = \"[(20, 'expired'), (20, 'expired'), (20, 'expired'), (20, 'expired')]\" ]" "$quiet"
gw_stop
check "feature records: a full record map is warned about (G016), and only that one" \
	'grep "G016" "$WORK/gw.log" | grep -q "\"tiny\"" && ! grep "G016" "$WORK/gw.log" | grep -qv "\"tiny\""' "$(grep G016 "$WORK/gw.log" | head -3)"
check "feature records: no error in the second log" '! grep -E " ERROR " "$WORK/gw.log" | grep -q .' "$(grep " ERROR " "$WORK/gw.log" | head -2)"
exit $ret
