#!/bin/bash
# race_docker.sh — several CPUs updating the one WIN entry at once (race/: one pinned thread per CPU calling
#   BPF_PROG_TEST_RUN on the same loaded program, packets dealt round-robin, main thread draining WINDOWS)
#   input: the first 10 MB piece of DDoS-SYN_Flood (N=100) and of Backdoor_Malware (N=10) written by run_docker.sh
#   prints per run: windows, packets counted vs IPv4+ARP packets run, windows whose packets != N, windows whose
#   len_sum is outside [min*packets, max*packets], window seq numbers sent more than once
# Usage: bash race_docker.sh   (after run_docker.sh, which builds and copies prog.o)
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd)
DATA=${DATA:-$HOME/datasets/feature_align/window}
C=/tmp/feat-window
(cd "$D/race" && cargo build --quiet --release --offline --target x86_64-unknown-linux-musl)
docker cp "$D/race/target/x86_64-unknown-linux-musl/release/window-race" wnc-gw:$C/window-race > /dev/null
docker cp "$DATA/out/DDoS-SYN_Flood/piece" wnc-gw:$C/syn.pcap > /dev/null
docker cp "$DATA/out/Backdoor_Malware/piece" wnc-gw:$C/bd.pcap > /dev/null
for t in 1 2 4 8; do docker exec wnc-gw $C/window-race $C/prog.o window100_tc $C/syn.pcap $t 10 100; done
for t in 1 2 4 8; do docker exec wnc-gw $C/window-race $C/prog.o window10_tc $C/bd.pcap $t 10 10; done
docker exec wnc-gw rm -f $C/syn.pcap $C/bd.pcap
