#!/bin/bash
# expire_docker.sh — connend under wnc-gw run with replayed traffic: the CONNS map read with and without the definition's
#   "expire": "deadline_ns" (conns.json has it; EXPIRE=0 drops it)
#   wnc-rep replays one IoT-23 scenario (tcpprep --cidr: the infected host's side goes out lan, the rest out wan; tcprewrite sets
#   the destination MAC to the gw port), wnc-gw reads ENDED (ring buffer), CONNS (every second) and STATS; the number of CONNS
#   entries is counted with bpftool (docker exec --privileged: the container itself has only CAP_BPF) every 10 s during the replay and for WAIT seconds after it
#   output: $OUT/<name>.expire<0|1>.{ce_ring,ce_conns,ce_stats}.jsonl, .entries (seconds since start, entries)
# Usage: bash expire_docker.sh [scenario] [cidr]   (docker/up.sh running; security_gateway built for x86_64-unknown-linux-musl)
#   EXPIRE=0|1 (default 1), PPS (default 2000), WAIT (default 80)
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd)
IOT=${IOT:-$HOME/datasets/iot23/extracted/run1/opt/Malware-Project/BigDataset/IoTScenarios}
OUT=${OUT:-$HOME/datasets/feature_align/connend_expire}
S=${1:-CTU-IoT-Malware-Capture-8-1}; CIDR=${2:-192.168.100.0/24}
EXPIRE=${EXPIRE:-1}; PPS=${PPS:-2000}; WAIT=${WAIT:-80}
GW="docker exec wnc-gw"; REP="docker exec wnc-rep"; B=/opt/sg/wnc-gw; T=/tmp/feat-connend-exp
NAME=${S//\//_}.expire$EXPIRE
if $GW sh -c "ps -eo stat=,args= | grep -qE '^[^Z][^ ]* +[^ ]*wnc-gw .* run\$'"; then echo "error: a wnc-gw run is already running in wnc-gw" >&2; exit 1; fi

(cd "$D" && env -u RUSTC -u RUSTC_WRAPPER CARGO_ENCODED_RUSTFLAGS=$'-Cdebuginfo=2\x1f-Clink-arg=--btf' \
  rustup run nightly-2026-11-13 cargo build --quiet --release --target bpfel-unknown-none -Z build-std=core)
$GW sh -c "rm -rf $T; mkdir -p $T"; $REP sh -c "rm -rf $T; mkdir -p $T"
docker cp "$D/target/bpfel-unknown-none/release/feature-connend" wnc-gw:$T/prog.o > /dev/null
for f in ended.json conns.json stats.json; do docker cp "$D/$f" wnc-gw:$T/ > /dev/null; done
[ "$EXPIRE" = 1 ] || $GW sed -i '/"expire"/d' $T/conns.json
pcap=$(ls "$IOT/$S"/*.pcap | head -1)
docker cp "$pcap" wnc-rep:$T/in.pcap > /dev/null
$REP sh -c "cd $T && tcpprep --cidr=$CIDR -i in.pcap -o in.cache && tcprewrite -c in.cache --enet-dmac=02:00:00:00:01:01,02:00:00:00:02:01 -i in.pcap -o rw.pcap"

$GW sh -c "cp /etc/wnc-gw/setting.toml $T/run.toml
for n in ce_ring:ended ce_conns:conns ce_stats:stats; do
  printf '\n[[features]]\nname = \"%s\"\nprogram = \"$T/prog.o\"\nentry = \"connend_tc\"\ndefinition = \"$T/%s.json\"\nhook = \"tc-ingress\"\ninterval = 1\n' \${n%%:*} \${n#*:} >> $T/run.toml
done
chmod 644 $T/*; chown root:root $T/*
rm -f /var/log/wnc-gw/features/ce_*.jsonl*
($B -c $T/run.toml run > /dev/null 2> $T/run.log & echo \$! > $T/run.pid)"
for i in $(seq 1 75); do $GW grep -q "traffic is inspected" $T/run.log 2>/dev/null && break; sleep 0.2; done
$GW grep -E "feature program attached|G0[0-9][0-9]" $T/run.log | cut -c28-200 | sed 's/^/   /'
entries() { docker exec --privileged wnc-gw sh -c "bpftool map dump name CONNS -j | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))'"; }
mkdir -p "$OUT"; : > "$OUT/$NAME.entries"
t0=$(date +%s)
$REP sh -c "cd $T && tcpreplay -q --pps=$PPS -c in.cache -i lan -I wan rw.pcap 2>&1 | grep -E 'Actual|Failed'" &
rp=$!
while kill -0 $rp 2> /dev/null; do echo "$(( $(date +%s) - t0 )) $(entries)" >> "$OUT/$NAME.entries"; sleep 10; done
end=$(( $(date +%s) - t0 ))
for i in $(seq 1 $(( WAIT / 10 ))); do sleep 10; echo "$(( $(date +%s) - t0 )) $(entries)" >> "$OUT/$NAME.entries"; done
$GW sh -c "kill -INT \$(cat $T/run.pid); while ps -o stat= -p \$(cat $T/run.pid) | grep -q '^[^Z]'; do sleep 0.2; done"
$GW grep -E "feature program detached|WARN|ERROR" $T/run.log | cut -c28-200 | sed 's/^/   /'
for f in ce_ring ce_conns ce_stats; do docker cp wnc-gw:/var/log/wnc-gw/features/$f.jsonl "$OUT/$NAME.$f.jsonl" > /dev/null; done
echo "replay ended at ${end}s; CONNS entries (s entries):"; tr '\n' ' ' < "$OUT/$NAME.entries"; echo
python3 -I - "$OUT/$NAME" <<'PY'
import collections, json, sys
p = sys.argv[1]
conns = [json.loads(l) for l in open(p + ".ce_conns.jsonl")]
ring = [json.loads(l) for l in open(p + ".ce_ring.jsonl")]
key = lambda r: (r["k_orig_h"], r["k_resp_h"], r["k_orig_p"], r["k_resp_p"], r["k_proto"], r["first_ns"])
seen = collections.Counter(key(r) for r in conns)
print(f"ce_conns lines {len(conns)}, connections {len(seen)}, written more than once {sum(1 for c in seen.values() if c > 1)}; ce_ring lines {len(ring)}")
PY
