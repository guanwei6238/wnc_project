#!/bin/bash
# run_docker.sh — CICIoT2023 windows from the window example, `wnc-gw features test` in the testbed's wnc-gw container
#   builds this crate, copies it to wnc-gw:/tmp/feat-window/, writes window.toml with four [[features]]:
#     win10 / win100: WINDOWS ring buffer (one record per full window), entry window{10,100}_tc_pcapts
#     win10p / win100p: WIN array map (the unfinished last window), same entries
#   each case: split like `tcpdump -C 10` (pcap2csv), stamp timestamps, run every piece through both features
#   output: $OUT/<case>/<piece>.{ring,partial}.jsonl; compare with compare.py
# Usage: bash run_docker.sh [case...]   (default: all cases below; docker/up.sh must be running)
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd)
DATA=${DATA:-$HOME/datasets/feature_align/window}
OUT=$DATA/out
GW="docker exec wnc-gw"
C=/tmp/feat-window
SPOT=$HOME/datasets/official_spot

declare -A PCAP=(
  [Backdoor_Malware]=$SPOT/iot_Backdoor_Malware.pcap
  [Recon-PingSweep]=$SPOT/iot_Recon-PingSweep.pcap
  [SqlInjection]=$SPOT/iot_SqlInjection.pcap
  [Uploading_Attack]=$SPOT/iot_Uploading_Attack.pcap
  [XSS]=$SPOT/iot_XSS.pcap
  [Mirai-udpplain]=$DATA/pcap/Mirai-udpplain.head.pcap
  [DDoS-SYN_Flood]=$DATA/pcap/DDoS-SYN_Flood.head.pcap
  [Mirai-greeth_flood]=$DATA/pcap/Mirai-greeth_flood.head.pcap
  [Mirai-greip_flood]=$DATA/pcap/Mirai-greip_flood.head.pcap
)
declare -A N=([Mirai-udpplain]=100 [DDoS-SYN_Flood]=100 [Mirai-greeth_flood]=100 [Mirai-greip_flood]=100)
# the .head.pcap files are the first 12 MB (head -c) of the pcaps on the NAS: only the first 10 MB piece is complete
declare -A PIECES=([Mirai-udpplain]=1 [DDoS-SYN_Flood]=1 [Mirai-greeth_flood]=1 [Mirai-greip_flood]=1)

(cd "$D" && env -u RUSTC -u RUSTC_WRAPPER CARGO_ENCODED_RUSTFLAGS=$'-Cdebuginfo=2\x1f-Clink-arg=--btf' \
  rustup run nightly-2026-11-13 cargo build --quiet --release --target bpfel-unknown-none -Z build-std=core)
$GW mkdir -p $C
docker cp "$D/target/bpfel-unknown-none/release/feature-window" wnc-gw:$C/prog.o > /dev/null
for f in windows.json partial.json; do docker cp "$D/$f" wnc-gw:$C/ > /dev/null; done
$GW sh -c "cp /etc/wnc-gw/setting.toml $C/window.toml
for n in win10:window10_tc_pcapts:windows.json win10p:window10_tc_pcapts:partial.json \
         win100:window100_tc_pcapts:windows.json win100p:window100_tc_pcapts:partial.json; do
  name=\${n%%:*}; rest=\${n#*:}; entry=\${rest%%:*}; def=\${rest#*:}
  printf '\n[[features]]\nname = \"%s\"\nprogram = \"$C/prog.o\"\nentry = \"%s\"\ndefinition = \"$C/%s\"\nhook = \"tc-ingress\"\n' \$name \$entry \$def >> $C/window.toml
done
chmod 644 $C/*; chown root:root $C/*"

cases=("$@")
[ ${#cases[@]} -eq 0 ] && cases=(Backdoor_Malware Recon-PingSweep SqlInjection Uploading_Attack XSS Mirai-udpplain DDoS-SYN_Flood
  Mirai-greeth_flood Mirai-greip_flood)
for c in "${cases[@]}"; do
  n=${N[$c]:-10}
  dir=$OUT/$c
  mkdir -p "$dir"
  rm -f "$dir"/piece* "$dir"/*.jsonl
  python3 -I "$D/pcap_stamp.py" split "${PCAP[$c]}" "$dir/piece"
  pieces=$(ls "$dir" | grep -E '^piece[0-9]*$' | sort -V)
  [ -n "${PIECES[$c]:-}" ] && pieces=$(echo "$pieces" | head -${PIECES[$c]})
  for p in $pieces; do
    python3 -I "$D/pcap_stamp.py" stamp "$dir/$p" "$dir/$p.ts.pcap" > /dev/null
    docker cp "$dir/$p.ts.pcap" wnc-gw:$C/in.pcap > /dev/null
    $GW /opt/sg/wnc-gw -c $C/window.toml features test win$n $C/in.pcap > "$dir/$p.ring.jsonl" 2> "$dir/$p.ring.log"
    $GW /opt/sg/wnc-gw -c $C/window.toml features test win${n}p $C/in.pcap > "$dir/$p.partial.jsonl" 2> "$dir/$p.partial.log"
    echo "$c $p (N=$n): $(tail -1 "$dir/$p.ring.log"); partial: $(wc -l < "$dir/$p.partial.jsonl")"
    rm -f "$dir/$p.ts.pcap"
  done
  $GW rm -f $C/in.pcap
done
