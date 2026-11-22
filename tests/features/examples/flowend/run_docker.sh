#!/bin/bash
# run_docker.sh — flowend under wnc-gw run with replayed traffic, compared with features test on the same packets
#   wnc-rep replays a cut of a dataset pcap: tcpprep splits by --cidr (client side goes out lan, the rest out wan),
#   tcprewrite sets the destination MAC to the gw port, so the frames reach gw's tc-ingress on both ports and are
#   then dropped by routing (no route to the dataset's addresses); nothing reaches cli or srv
#   two [[features]] (flowend_ended: ring buffer, flowend_open: hash map read every 2 s), both entry flowend_tc
#   (bpf_ktime_get_ns); reference: features test ended/open of align_docker.sh's test.toml (flowend_tc_pcap) on the
#   same packets stamped with their pcap times
# Usage: bash run_docker.sh <raw.pcap> <stamped.pcap> <client cidr>   (run align_docker.sh first: it builds and copies the program)
set -e
D=$(cd "$(dirname "$0")" && pwd); GW="docker exec wnc-gw"; REP="docker exec wnc-rep"; B=/opt/sg/wnc-gw; T=/tmp/feat-flowend
RAW=${1:?raw pcap}; STAMPED=${2:?stamped pcap}; CIDR=${3:?client cidr}
W=${W:-$HOME/datasets/feature_align/flowend}; OUT=/var/log/wnc-gw/features; NAME=$(basename "$RAW" .pcap)
if $GW sh -c "ps -eo stat=,args= | grep -qE '^[^Z][^ ]* +[^ ]*wnc-gw .* run\$'"; then echo "error: a wnc-gw run is already running in wnc-gw (another test?)" >&2; exit 1; fi

$REP mkdir -p $T
docker cp "$RAW" wnc-rep:$T/$NAME.pcap > /dev/null
$REP sh -c "cd $T && tcpprep --cidr=$CIDR -i $NAME.pcap -o $NAME.cache && tcprewrite -c $NAME.cache --enet-dmac=02:00:00:00:01:01,02:00:00:00:02:01 -i $NAME.pcap -o $NAME.rw.pcap"
docker cp "$STAMPED" wnc-gw:$T/$NAME.stamped.pcap > /dev/null

$GW sh -c "cp /etc/wnc-gw/setting.toml $T/run.toml
for n in flowend_ended:ended:1 flowend_open:open:2; do
  IFS=: read name def every <<EOF
\$n
EOF
  printf '\n[[features]]\nname = \"%s\"\nprogram = \"$T/flowend.o\"\nentry = \"flowend_tc\"\ndefinition = \"$T/%s.json\"\nhook = \"tc-ingress\"\ninterval = %s\n' \$name \$def \$every >> $T/run.toml
done
chmod 644 $T/*; chown root:root $T/*
$B -c $T/test.toml features test ended $T/$NAME.stamped.pcap > $T/$NAME.ref_ended.jsonl 2> /dev/null
$B -c $T/test.toml features test open $T/$NAME.stamped.pcap > $T/$NAME.ref_open.jsonl 2> /dev/null
rm -f $OUT/flowend_ended.jsonl* $OUT/flowend_open.jsonl*
($B --log-level debug -c $T/run.toml run > /dev/null 2> $T/run.log & echo \$! > $T/run.pid)"
for i in $(seq 1 75); do $GW grep -q "traffic is inspected" $T/run.log 2>/dev/null && break; sleep 0.2; done
$GW grep -E "feature program|G0[0-9][0-9]" $T/run.log | cut -c28-200 | sed 's/^/   /'
$REP sh -c "cd $T && tcpreplay -q -c $NAME.cache -i lan -I wan $NAME.rw.pcap 2>&1 | grep -E 'Actual|Failed'"
sleep 5
$GW sh -c "kill -INT \$(cat $T/run.pid); while ps -o stat= -p \$(cat $T/run.pid) | grep -q '^[^Z]'; do sleep 0.2; done"
$GW grep -E "feature program detached" $T/run.log | cut -c28-200 | sed 's/^/   /'
mkdir -p "$W/run"
for f in flowend_ended flowend_open; do docker cp wnc-gw:$OUT/$f.jsonl "$W/run/$NAME.$f.jsonl" > /dev/null; done
for f in ref_ended ref_open; do docker cp wnc-gw:$T/$NAME.$f.jsonl "$W/run/$NAME.$f.jsonl" > /dev/null; done
$GW rm -f $OUT/flowend_ended.jsonl $OUT/flowend_open.jsonl $T/$NAME.stamped.pcap
$REP rm -f $T/$NAME.pcap $T/$NAME.rw.pcap $T/$NAME.cache
python3 -I "$D/compare_run.py" "$W/run/$NAME"
