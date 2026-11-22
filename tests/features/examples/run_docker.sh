#!/bin/bash
# run_docker.sh — perpacket, ladder and timewindow under `wnc-gw run` with a replayed pcap (routed testbed)
#   three [[features]] on tc-ingress: fa_perpacket (PP_EVENTS ringbuf), fa_ladder (LD_EVENTS ringbuf),
#   fa_timewindow (TW_COUNTS per-CPU hash, read every 10 s); wnc-rep rewrites the MACs (dst = gw eth0, src = rep lan)
#   and replays PCAP on its lan port; gw has no route for the dataset's addresses, so rp_filter drops the packets
#   after tc ingress (nothing is forwarded or inspected). With the original MACs the bridge learns the dataset's
#   router MAC on rep's port and stops flooding: gw saw 125 of 197,575 packets.
#   CPUS="1 2": one tcpreplay per CPU (taskset) at the same time; veth runs the receiver on the sender's CPU
#   tcpdump -p on gw eth0 captures the same packets (snaplen 200) as the reference for gaps and windows
#   output: $DATA/timewindow/run.TAG/{fa_*.jsonl, cap.pcap, run.log}
# Usage: bash run_docker.sh PCAP TAG [tcpreplay options, e.g. --topspeed]
#   refuses to start while another wnc-gw run is up; stops its own wnc-gw and tcpdump at the end
source "$(dirname "$0")/lib.sh"
PCAP=$1 TAG=$2; shift 2
K=timewindow; W=/tmp/feat-$K; OUT=/var/log/wnc-gw/features; R="docker exec wnc-rep"
if $GW sh -c 'ps -eo stat=,comm= | grep -q "^[^Z].* wnc-gw$"'; then echo "error: another wnc-gw is running: $($GW pgrep -a wnc-gw)"; exit 1; fi
set -e
build_prog
push $K "$EX/perpacket/perpacket.json" "$EX/ladder/ladder.json" "$EX/timewindow/timewindow.json"
write_toml $K setting fa_perpacket:perpacket:perpacket.json:tc-ingress fa_ladder:ladder:ladder.json:tc-ingress \
  fa_timewindow:timewindow:timewindow.json:tc-ingress:10
$GW sh -c "rm -f $OUT/fa_*.jsonl $OUT/fa_*.jsonl.1 $W/cap.pcap $W/run.log"
$GW sh -c "($B --log-level debug -c $W/$K.toml run > /dev/null 2> $W/run.log &)"
for i in $(seq 1 100); do $GW grep -q "traffic is inspected" $W/run.log 2>/dev/null && break; sleep 0.2; done
$GW grep -E "feature program|G0[0-9][0-9]" $W/run.log | cut -c28-220 | sed 's/^/   /'
$GW sh -c "(tcpdump -p -i eth0 -s 200 -w $W/cap.pcap ip > /dev/null 2> $W/tcpdump.log &)"
sleep 1
$R mkdir -p $W
docker cp "$PCAP" wnc-rep:$W/replay.pcap > /dev/null
echo "=== replay $(basename "$PCAP") $*"
$R tcprewrite --enet-dmac=02:00:00:00:01:01 --enet-smac=$($R cat /sys/class/net/lan/address) -i $W/replay.pcap -o $W/replay.rw.pcap
if [ -z "$CPUS" ]; then
  $R tcpreplay -i lan "$@" $W/replay.rw.pcap 2>&1 | grep -E "Actual|Rated|Failed|Retried" | sed 's/^/   /'
else
  for c in $CPUS; do $R taskset -c $c tcpreplay -i lan "$@" $W/replay.rw.pcap > /tmp/feat-replay.$c.log 2>&1 & done
  wait
  for c in $CPUS; do grep -E "Actual|Rated|Failed" /tmp/feat-replay.$c.log | sed "s/^/   cpu $c /"; rm -f /tmp/feat-replay.$c.log; done
fi
sleep 12
$GW pkill -INT -x tcpdump || true
$GW sh -c 'pkill -INT -x wnc-gw; while ps -eo stat=,comm= | grep -q "^[^Z].* wnc-gw$"; do sleep 0.2; done'
$GW grep -E "feature program detached|G01[1-4]" $W/run.log | cut -c28-220 | sed 's/^/   /'
$GW cat $W/tcpdump.log | tail -3 | sed 's/^/   /'
D=$DATA/$K/run.$TAG; mkdir -p "$D"
for f in fa_perpacket fa_ladder fa_timewindow; do docker cp wnc-gw:$OUT/$f.jsonl "$D/" > /dev/null; done
docker cp wnc-gw:$W/cap.pcap "$D/" > /dev/null; docker cp wnc-gw:$W/run.log "$D/" > /dev/null
$R rm -f $W/replay.pcap $W/replay.rw.pcap
ls -la "$D" | sed 's/^/   /'
