#!/bin/bash
# test_docker.sh — wnc-gw features test (BPF_PROG_TEST_RUN) for one example kind in the testbed's wnc-gw container
#   builds shared_prog/, copies prog.o, KIND/*.json and PCAP to wnc-gw:/tmp/feat-KIND/, writes KIND.toml, runs doctor,
#   then `features test` once per FEATURE; output: $DATA/KIND/FEATURE.<pcap name>.jsonl, .log (stderr)
# Usage: bash test_docker.sh KIND PCAP NAME:ENTRY:DEFINITION[:INTERVAL]...
#   e.g. bash test_docker.sh perpacket ~/datasets/throughput/pcaps_cic/C17_Benign.pcap perpacket:perpacket:perpacket.json
set -e
source "$(dirname "$0")/lib.sh"
KIND=$1 PCAP=$2; shift 2
build_prog
push "$KIND" "$EX/$KIND"/*.json "$PCAP"
specs=(); names=()
for s in "$@"; do
  IFS=: read -r name entry def interval <<< "$s"
  specs+=("$name:$entry:$def:tc-ingress:$interval"); names+=("$name")
done
write_toml "$KIND" setting "${specs[@]}"
$GW $B -c /tmp/feat-$KIND/$KIND.toml doctor 2>&1 | sed -n '/^feature /,/^$/p;/G0[0-9][0-9]/p' || true
mkdir -p "$DATA/$KIND"
P=$(basename "$PCAP" .pcap)
for name in "${names[@]}"; do
  out=$DATA/$KIND/$name.$P
  $GW $B -c /tmp/feat-$KIND/$KIND.toml features test "$name" "/tmp/feat-$KIND/$(basename "$PCAP")" > "$out.jsonl" 2> "$out.log" || { tail -5 "$out.log"; exit 1; }
  echo "$name: $(tail -1 "$out.log") -> $out.jsonl"
done
