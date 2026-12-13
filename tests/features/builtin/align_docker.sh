#!/bin/bash
# align_docker.sh — every built-in output (builtin_features, DECISIONS.md §25) gives the same records as the example program
#   it came from (../examples, run as a [[features]] program on tc-ingress), with `wnc-gw features test` on the same pcap.
#   Both read bpf_ktime_get_ns(), so compare3.py leaves out the fields that differ between two runs of the example (and
#   timewindow's kind 5 records, whose keys depend on time).
# Needs: the routed testbed up (docker/), the examples built (each example's README), CIC-IDS2017 and IoT-23 pcaps below.
# Usage: bash align_docker.sh [feature...]       Output: $OUT/<feature>.<pcap>.<output>.{sep1,sep2,builtin}.jsonl, summary.txt
HERE=$(cd "$(dirname "$0")" && pwd); EX=$(cd "$HERE/../examples" && pwd)
OUT=${OUT:-$HOME/datasets/feature_align/builtin}
CIC=$HOME/datasets/throughput/pcaps_cic
IOT=$HOME/datasets/iot23/extracted/run1/opt/Malware-Project/BigDataset/IoTScenarios
GW="docker exec wnc-gw"; B=/opt/sg/wnc-gw; D=/tmp/builtin-align
mkdir -p "$OUT"
$GW sh -c "rm -rf $D; mkdir -p $D"
for f in shared_prog/target/bpfel-unknown-none/release/feature-examples window/target/bpfel-unknown-none/release/feature-window \
  flowend/target/bpfel-unknown-none/release/flowend connend/target/bpfel-unknown-none/release/feature-connend; do
  docker cp "$EX/$f" wnc-gw:$D/$(basename $f).o > /dev/null || exit 1
done
for f in perpacket/perpacket.json firstn/firstn.json ladder/ladder.json timewindow/timewindow.json window/windows.json \
  window/partial.json flowend/ended.json flowend/open.json flowend/lost.json connend/ended.json connend/conns.json connend/stats.json; do
  docker cp "$EX/$f" wnc-gw:$D/$(dirname $f)_$(basename $f) > /dev/null || exit 1
done
$GW sh -c "chmod 644 $D/*"

# one <feature> <pcap on the laptop> <object> <entry> <output:example definition>...
one() {
  local feat=$1 pcap=$2 obj=$3 entry=$4; shift 4
  local t=$D/$feat.toml outs="" body="" m out def
  for m in "$@"; do outs="$outs, \"${m%%:*}\""; done
  for m in "$@"; do
    out=${m%%:*}; def=${m##*:}
    body="$body"$'\n'"[[features]]"$'\n'"name = \"sep_$out\""$'\n'"program = \"$D/$obj\""$'\n'"entry = \"$entry\""$'\n'
    body="$body""definition = \"$D/$def\""$'\n'"hook = \"tc-ingress\""$'\n'
  done
  { echo "builtin_features = [${outs#, }]"; $GW cat /etc/wnc-gw/setting.toml; printf '%s\n' "$body"; } | docker exec -i wnc-gw sh -c "cat > $t; chmod 644 $t"
  docker cp "$pcap" wnc-gw:$D/in.pcap > /dev/null
  for m in "$@"; do
    out=${m%%:*}
    local o=$OUT/$feat.$(basename "$pcap" .pcap).$out
    $GW $B -c $t features test sep_$out $D/in.pcap > $o.sep1.jsonl 2> $o.sep1.log || { echo "$feat $out: separate failed: $(tail -1 $o.sep1.log)"; continue; }
    $GW $B -c $t features test sep_$out $D/in.pcap > $o.sep2.jsonl 2> $o.sep2.log
    $GW $B -c $t features test $out $D/in.pcap > $o.builtin.jsonl 2> $o.builtin.log || { echo "$feat $out: built-in failed: $(tail -1 $o.builtin.log)"; continue; }
    local extra=(); [ $out = timewindow ] && extra=(--drop-kind5)
    echo "$feat $(basename "$pcap") $out: $(python3 -I "$HERE/compare3.py" $o.sep1.jsonl $o.sep2.jsonl $o.builtin.jsonl "${extra[@]}")" | tee -a "$OUT/summary.txt"
  done
  $GW rm -f $D/in.pcap
}

feats=("$@"); [ ${#feats[@]} -eq 0 ] && feats=(perpacket firstn ladder timewindow window flowend connend)
date -u +"%FT%TZ start ${feats[*]}" >> "$OUT/summary.txt"
iot=$(ls $IOT/CTU-IoT-Malware-Capture-8-1/*.pcap)
for f in "${feats[@]}"; do
  case $f in
  perpacket) one perpacket $CIC/C17_Benign.pcap feature-examples.o perpacket "perpacket:perpacket_perpacket.json" ;;
  firstn) one firstn $CIC/C17_Benign.pcap feature-examples.o firstn "firstn:firstn_firstn.json" ;;
  ladder) one ladder $CIC/C17_Benign.pcap feature-examples.o ladder "ladder:ladder_ladder.json" ;;
  timewindow) one timewindow $CIC/C17_Portscan.pcap feature-examples.o timewindow "timewindow:timewindow_timewindow.json" ;;
  window) one window $CIC/C17_Benign.pcap feature-window.o window10_tc "window:window_windows.json" "window_partial:window_partial.json" ;;
  flowend)
    for p in $CIC/C17_Benign.pcap "$iot"; do
      one flowend "$p" flowend.o flowend_tc "flowend_ended:flowend_ended.json" "flowend_open:flowend_open.json" "flowend_lost:flowend_lost.json"
    done ;;
  connend)
    for p in $CIC/C17_Benign.pcap "$iot"; do
      one connend "$p" feature-connend.o connend_tc "connend_ended:connend_ended.json" "connend_conns:connend_conns.json" "connend_stats:connend_stats.json"
    done ;;
  esac
done
