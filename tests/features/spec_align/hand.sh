#!/bin/bash
# hand.sh — the ladder, window and flowend example specs against the hand-written programs they reproduce, on the
# same pcaps with the pcaps' times. Reuses the hand-written programs' outputs in ~/datasets/feature_align/ (window,
# flowend) and runs the programs again where there are none. Usage: bash hand.sh [out dir]; BIN=<wnc-gw>; exit code 0
# when every record is the same, or differs only in a way README.md lists.
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$D/../../../security_gateway" && pwd); EX=$D/../examples
DATA=~/datasets/feature_align
OUT=${1:-$DATA/spec_record}
BIN=${BIN:-$ROOT/target/x86_64-unknown-linux-musl/debug/wnc-gw}
mkdir -p "$OUT/in"
cp "$ROOT"/spec_examples/{ladder,window,flowend}.json "$OUT/in/"
# The hand-written programs keep an idle flow until its next packet: compare without "expire", and end a flow of one
# packet after 120 s as they do.
python3 -I - "$OUT/in" <<'PY'
import json, pathlib, sys
for name in ("ladder", "flowend"):
    path = pathlib.Path(sys.argv[1], f"{name}.json")
    spec = json.loads(path.read_text())
    del spec["expire"], spec["expire_send"]
    if name == "flowend":
        old, = (e for e in spec["end"] if e["name"] == "timeout")
        packets = {"op": "add", "args": ["fwd_pkts", "bwd_pkts"]}
        one = {"name": "one_packet", "before": True, "when": {"op": "all", "args": [old["when"], {"op": "eq", "args": [packets, 1]}]}, "send": False, "then": "reset"}
        old["when"] = {"op": "all", "args": [old["when"], {"op": "gt", "args": [packets, 1]}]}
        spec["end"].append(one)
    path.write_text(json.dumps(spec))
PY
sed 's/"args": \["packets", 10\]/"args": ["packets", 100]/' "$OUT/in/window.json" > "$OUT/in/window100.json"
cmp -s "$OUT/in/window.json" "$OUT/in/window100.json" && { echo "error: window.json has no rule on 10 packets" >&2; exit 1; }
for f in ended open; do cp "$EX/flowend/$f.json" "$OUT/in/hand_$f.json"; done
cp "$EX/ladder/ladder.json" "$OUT/in/hand_ladder.json"
cp "$EX/shared_prog/target/bpfel-unknown-none/release/feature-examples" "$OUT/in/shared.o"
cp "$EX/flowend/target/bpfel-unknown-none/release/flowend" "$OUT/in/flowend.o"
{
  printf 'mode = "bridge"\n[ports]\nlan = "a"\nwan = "b"\n'
  for n in ladder window window100 flowend; do printf '[[features]]\nname = "%s"\nspec = "/tmp/in/%s.json"\n' $n $n; done
  for n in ladder:shared:ladder ended:flowend:flowend_tc_pcap open:flowend:flowend_tc_pcap; do
    IFS=: read -r def prog entry <<< "$n"
    printf '[[features]]\nname = "hand_%s"\nprogram = "/tmp/in/%s.o"\nentry = "%s"\ndefinition = "/tmp/in/hand_%s.json"\nhook = "tc-ingress"\n' "$def" "$prog" "$entry" "$def"
  done
} > "$OUT/in/c.toml"

# test_run NAME FEATURE PCAP [--pcap-time]: root owns the copies in /tmp, as wnc-gw asks of a program's files.
test_run() {
  timeout 300 docker run --rm --memory 4g --entrypoint sh --cap-drop ALL --cap-add BPF --cap-add NET_ADMIN -v "$BIN":/b:ro -v "$OUT/in":/in:ro \
    -v "$3":/p.pcap:ro "${IMAGE:-wnc-lab-gw:latest}" -c "cp -r /in /tmp/in && /b -c /tmp/in/c.toml features test ${4:-} $2 /p.pcap" \
    > "$OUT/$1.$2.jsonl" 2> "$OUT/$1.$2.log" || { echo "error: $1 $2:" >&2; tail -3 "$OUT/$1.$2.log" >&2; return 1; }
}

fail=0
wait_all() { for p in $(jobs -p); do wait "$p" || fail=1; done; }

for c in Backdoor_Malware:window Recon-PingSweep:window SqlInjection:window Uploading_Attack:window XSS:window \
         DDoS-SYN_Flood:window100 Mirai-greeth_flood:window100 Mirai-greip_flood:window100 Mirai-udpplain:window100; do
  for ref in "$DATA/window/out/${c%:*}"/*.ring.jsonl; do
    piece=$(basename "$ref" .ring.jsonl)
    test_run "window.${c%:*}.$piece" "${c#*:}" "$DATA/window/out/${c%:*}/$piece" --pcap-time &
  done
  [ "$(jobs -rp | wc -l)" -lt 4 ] || wait_all
done
wait_all
W=$DATA/flowend/pcap
for p in ids2017_wed:$W/ids2017_wed.pcap portscan:$DATA/timewindow/replay.C17_Portscan.pcap; do
  test_run "${p%%:*}" ladder "${p#*:}" --pcap-time & test_run "${p%%:*}" hand_ladder "${p#*:}" &
done
wait_all
for p in ddos0112_p0 wed60; do test_run "$p" flowend "$W/$p.pcap" --pcap-time & done
test_run ids2017_wed flowend "$W/ids2017_wed.pcap" --pcap-time &
for k in ended open; do test_run ids2017_wed "hand_$k" "$W/ids2017_wed.pcap" & done
wait_all
[ $fail = 0 ] || exit 1
systemd-run --user --quiet --wait --pipe --collect -p MemoryMax=6G -p MemorySwapMax=0 python3 -I "$D/hand_compare.py" "$DATA" "$OUT"
