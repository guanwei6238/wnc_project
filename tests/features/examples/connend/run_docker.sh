#!/bin/bash
# run_docker.sh — IoT-23 connections from the connend example, `wnc-gw features test` in the testbed's wnc-gw container
#   builds this crate, copies it to wnc-gw:/tmp/feat-connend/, writes connend.toml with three [[features]] per Zeek
#   version profile (V = 25, 26, 30: entries connend_tc_pcapts_bro25, _bro26, connend_tc_pcapts; timestamps from
#   ../window/pcap_stamp.py), all on the same program:
#     ce_ring<V>: ENDED ring buffer (reason 1 = snapshot when a TCP close completes, 2 = ended by a timer or reuse)
#     ce_map<V>: CONNS hash map (connections still open when the pcap ends; Zeek writes these at the end too)
#     ce_stats<V>: STATS array (packets, skipped packets, insert failures)
#   each scenario runs the whole pcap three times per profile (features test reads one map per run; same pcap, same
#   result); output: $OUT/<scenario>.<V>.{ring,map,stats}.jsonl; compare with compare.py
# Usage: bash run_docker.sh [scenario...]   (default: all below; docker/up.sh must be running)
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd)
DATA=${DATA:-$HOME/datasets/feature_align/connend}
OUT=$DATA/out
IOT=${IOT:-$HOME/datasets/iot23/extracted/run1/opt/Malware-Project/BigDataset/IoTScenarios}
GW="docker exec wnc-gw"
C=/tmp/feat-connend

(cd "$D" && env -u RUSTC -u RUSTC_WRAPPER CARGO_ENCODED_RUSTFLAGS=$'-Cdebuginfo=2\x1f-Clink-arg=--btf' \
  rustup run nightly-2026-11-13 cargo build --quiet --release --target bpfel-unknown-none -Z build-std=core)
$GW mkdir -p $C
docker cp "$D/target/bpfel-unknown-none/release/feature-connend" wnc-gw:$C/prog.o > /dev/null
for f in ended.json conns.json stats.json; do docker cp "$D/$f" wnc-gw:$C/ > /dev/null; done
$GW sh -c "cp /etc/wnc-gw/setting.toml $C/connend.toml
for v in 25:connend_tc_pcapts_bro25 26:connend_tc_pcapts_bro26 30:connend_tc_pcapts; do
  ver=\${v%%:*}; entry=\${v#*:}
  for n in ring:ended.json map:conns.json stats:stats.json; do
    name=ce_\${n%%:*}\$ver; def=\${n#*:}
    printf '\n[[features]]\nname = \"%s\"\nprogram = \"$C/prog.o\"\nentry = \"%s\"\ndefinition = \"$C/%s\"\nhook = \"tc-ingress\"\n' \$name \$entry \$def >> $C/connend.toml
  done
done
chmod 644 $C/*; chown root:root $C/*"

scenarios=("$@")
[ ${#scenarios[@]} -eq 0 ] && scenarios=(CTU-IoT-Malware-Capture-8-1 CTU-IoT-Malware-Capture-20-1 CTU-IoT-Malware-Capture-21-1
  CTU-Honeypot-Capture-4-1 CTU-Honeypot-Capture-7-1/Somfy-01 CTU-IoT-Malware-Capture-3-1)
mkdir -p "$OUT"
for s in "${scenarios[@]}"; do
  name=${s//\//_}
  pcap=$(ls "$IOT/$s"/*.pcap)
  python3 -I "$D/../window/pcap_stamp.py" stamp "$pcap" "$DATA/$name.ts.pcap" > /dev/null
  docker cp "$DATA/$name.ts.pcap" wnc-gw:$C/in.pcap > /dev/null
  for v in 25 26 30; do
    for f in ring map stats; do
      $GW /opt/sg/wnc-gw -c $C/connend.toml features test ce_$f$v $C/in.pcap > "$OUT/$name.$v.$f.jsonl" 2> "$OUT/$name.$v.$f.log"
    done
    echo "$name V=$v: $(tail -1 "$OUT/$name.$v.ring.log" | sed 's/ from [^:]*:/:/'); map $(grep -c '^{' "$OUT/$name.$v.map.jsonl")"
  done
  $GW rm -f $C/in.pcap
  rm -f "$DATA/$name.ts.pcap"
done
