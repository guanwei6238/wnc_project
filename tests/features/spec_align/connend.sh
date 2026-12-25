#!/bin/bash
# connend.sh — the "connection" spec against the hand-written connend program on whole IoT-23 pcaps, with the
# pcaps' times. The hand-written program's output is what examples/connend/run_docker.sh wrote (compared with the
# official conn.log there). Usage: bash connend.sh [out dir]; exit code 0 when every record is the same.
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$D/../../../security_gateway" && pwd)
IOT=~/datasets/iot23/extracted/run1/opt/Malware-Project/BigDataset/IoTScenarios
REF=~/datasets/feature_align/connend/out
OUT=${1:-~/datasets/feature_align/spec_connend}
BIN=${BIN:-$ROOT/target/x86_64-unknown-linux-musl/debug/wnc-gw}
mkdir -p "$OUT"
printf 'mode = "bridge"\n[ports]\nlan = "a"\nwan = "b"\n' > "$OUT/c.toml"
for v in 2.5 2.6 3.0; do
  n=${v/./}
  sed "s/\"connection\": {}/\"connection\": {\"zeek\": \"$v\", \"ring_size\": 67108864}/" "$ROOT/spec_examples/connend.json" > "$OUT/z$n.json"
  printf '[[features]]\nname = "z%s"\nspec = "/o/z%s.json"\n' "$n" "$n" >> "$OUT/c.toml"
done
one() {
  local name=$1 pcap=$2 v=$3
  timeout 300 docker run --rm --entrypoint /b --cap-drop ALL --cap-add BPF --cap-add NET_ADMIN -v "$BIN":/b:ro -v "$OUT":/o:ro \
    -v "$pcap":/p.pcap:ro "${IMAGE:-wnc-lab-gw:latest}" -c /o/c.toml features test --pcap-time "z$v" /p.pcap \
    > "$OUT/$name.$v.jsonl" 2> "$OUT/$name.$v.log"
}
for ref in "$REF"/*.30.ring.jsonl; do
  name=$(basename "$ref" .30.ring.jsonl)
  pcap=$(ls "$IOT/${name/_//}"/*.pcap | head -1)
  for v in 25 26 30; do one "$name" "$pcap" "$v" & done
  wait
done
python3 -I "$D/connend_compare.py" "$REF" "$OUT"
