#!/bin/bash
# align_docker.sh — flowend against the official CICFlowMeter CSVs with wnc-gw features test (testbed's wnc-gw container)
#   builds the program, writes [[features]] ended/open (pcap timestamps), runs each segment, compares with compare_csv.py
#   segments (stamped pcaps from stamp_pcap.py) are in $W/pcap, results in $W/out and $W/cmp
# Usage: bash align_docker.sh [segment...]   (default: all of ddos0112_p0 ids2017_wed ids2017_mon)
set -e
D=$(cd "$(dirname "$0")" && pwd); GW="docker exec wnc-gw"; B=/opt/sg/wnc-gw; T=/tmp/feat-flowend
W=${W:-$HOME/datasets/feature_align/flowend}
DDOS_CSV=$HOME/datasets/cicddos2019/dl/CSV-01-12.zip; IDS_CSV=$W/dl/GeneratedLabelledFlows.zip
SEGMENTS=${*:-ddos0112_p0 ids2017_wed ids2017_mon}

(cd "$D" && env -u RUSTC -u RUSTC_WRAPPER CARGO_ENCODED_RUSTFLAGS=$'-Cdebuginfo=2\x1f-Clink-arg=--btf' \
  rustup run nightly-2026-11-13 cargo build --quiet --release --target bpfel-unknown-none -Z build-std=core)
$GW mkdir -p $T
docker cp "$D/target/bpfel-unknown-none/release/flowend" wnc-gw:$T/flowend.o > /dev/null
for f in ended.json open.json lost.json; do docker cp "$D/$f" wnc-gw:$T/ > /dev/null; done
$GW sh -c "cp /etc/wnc-gw/setting.toml $T/test.toml
for n in ended:flowend_tc_pcap:ended open:flowend_tc_pcap:open ended_pad:flowend_tc_pcap_pad:ended open_pad:flowend_tc_pcap_pad:open; do
  IFS=: read name entry def <<EOF
\$n
EOF
  printf '\n[[features]]\nname = \"%s\"\nprogram = \"$T/flowend.o\"\nentry = \"%s\"\ndefinition = \"$T/%s.json\"\nhook = \"tc-ingress\"\n' \$name \$entry \$def >> $T/test.toml
done
chmod 644 $T/*; chown root:root $T/*"

mkdir -p "$W/out" "$W/cmp"
for seg in $SEGMENTS; do
  case $seg in
    ddos0112_p0) pad=; csv=(--csv-zip "$DDOS_CSV" --members 01-12/DrDoS_NTP.csv --tz-hours 4 --flags ddos2019);;
    ids2017_wed) pad=_pad; csv=(--csv-zip "$IDS_CSV" --members "TrafficLabelling /Wednesday-workingHours.pcap_ISCX.csv" --tz-hours 3 --flags ids2017 --minute);;
    ids2017_mon) pad=_pad; csv=(--csv-zip "$IDS_CSV" --members "TrafficLabelling /Monday-WorkingHours.pcap_ISCX.csv" --tz-hours 3 --flags ids2017 --minute);;
    *) echo "error: unknown segment $seg" >&2; exit 1;;
  esac
  docker cp "$W/pcap/$seg.pcap" wnc-gw:$T/ > /dev/null
  for kind in ended open; do
    $GW sh -c "$B -c $T/test.toml features test $kind$pad $T/$seg.pcap > $T/$seg.$kind.jsonl 2> $T/$seg.$kind.log; tail -1 $T/$seg.$kind.log"
    $GW grep -q '^ran ' $T/$seg.$kind.log || { echo "error: features test $kind$pad did not finish; see $T/$seg.$kind.log" >&2; exit 1; }
    docker cp wnc-gw:$T/$seg.$kind.jsonl "$W/out/" > /dev/null
  done
  $GW rm -f $T/$seg.pcap
  read -r first last < <(python3 -I -c "
import struct, sys
f = open(sys.argv[1], 'rb'); f.read(24); first = last = None
while (h := f.read(16)) and len(h) == 16:
    s, u, n, _ = struct.unpack('<IIII', h); f.seek(n, 1); t = s + u / 1e6; first = t if first is None else first; last = t
print(f'{first:.6f} {last:.6f}')" "$W/pcap/$seg.pcap")
  systemd-run --user --quiet --unit "feat-flowend-cmp-$seg" --wait --collect -p MemoryMax=6G -p MemorySwapMax=0 \
    python3 -I "$D/compare_csv.py" "${csv[@]}" --ended "$W/out/$seg.ended.jsonl" --open "$W/out/$seg.open.jsonl" \
    --seg-start "$first" --seg-end "$last" --out "$W/cmp/$seg" > /dev/null
  echo "=== $seg: $(python3 -I -c "import json,sys; s=json.load(open(sys.argv[1])); print({k: s[k] for k in ('csv_rows_in_window', 'eligible', 'matched', 'unmatched', 'same_direction')})" "$W/cmp/$seg/summary.json")"
done
