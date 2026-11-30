#!/bin/bash
# feat_run.sh — per-packet CPU of the example feature programs on the Pi, next to T (TC trust only); laptop side
#   copy of tests/cpu_alloc/trust_run.sh (experiment 15's harness) with one workload per example instead of FEATURE:
#   T = current wnc-gw, tc backend, every connection of <slice>.fp trusted, no feature program
#   Pp perpacket, Fn firstn, Ld ladder, Tw timewindow (interval 10), Wn window (window10_tc): T plus that one [[features]]
#   Fl flowend, Ce connend: T plus two [[features]] (ring buffer of ended records + hash map of open ones, interval 1);
#     on 2026-11-21 each [[features]] loaded its own copy of the program, so every packet ran two; since 2026-11-30 they share one
#   all on hook tc-egress; the Pi's planb_pi.sh is started with GW=/tmp/wncgw/featwrap/wnc-gw (wnc-gw-feat), which appends
#   /tmp/wncgw/feat/<workload>.toml to setting.toml before exec'ing the real wnc-gw
# Prerequisites: same as trust_run.sh (Pi: pi_lab_mode.sh up 1000, suricata.service stopped, /tmp/wncgw/wnc-gw, make_configs.sh,
#   ~/cpu_alloc/trust/<slice>.fp.flows; laptop: wnc-gen running with eno2.20, /out/trust/<slice>.fp[.rt].{pcap,cache}), then `deploy`
# Usage: bash feat_run.sh deploy                              copy programs, definitions, wrapper and per-workload toml to the Pi
#       bash feat_run.sh sweep <workload> <slice> <round>     rate sweep for one point (current topology; MODE must match the Pi)
#       bash feat_run.sh phase <bridge|routed> <slice> <round>  switch topology if needed, all $WORKLOADS in random order
#       bash feat_run.sh all                                  bridge C17_Benign 1 2, bridge S_m60 1 2, routed C17_Benign 1 2, routed S_m60 1 2
# Results: $OUT/$KVL (one line per rate, same fields as trust_run.sh, exp=$EXP, plus gw_ns: CPU time of the wnc-gw process between the
#   two snapshots), $OUT/$STATS (one line per feature per sweep)
LAN=${LAN:-enx9c69d3241bd9}; WAN=${WAN:-eno2}; PI=${PI:-wnc@10.254.254.2}
OUT=${OUT:-/home/sixsquare/datasets/throughput/cpu_alloc}; KVL=${KVL:-feat_examples.kvl}; STATS=${STATS:-feat_examples_stats.kvl}
EXP=${EXP:-fx}
HERE=$(cd "$(dirname "$0")" && pwd); EX=$(dirname "$HERE"); CA=$(cd "$HERE/../../../cpu_alloc" && pwd)
G="docker exec wnc-gen"
SSH="ssh -o ConnectTimeout=20 -o ServerAliveInterval=5 -o ServerAliveCountMax=6 $PI"
P="sudo bash ~/cpu_alloc/alloc_pi.sh"
WORKLOADS=${WORKLOADS:-"T Pp Fn Ld Tw Fl Ce Wn"}
FAST_RATES=${FAST_RATES:-"20000 50000 80000 100000 120000 150000 180000 220000 260000 300000 350000 400000"}
FD=/tmp/wncgw/feat; FO=/var/log/wnc-gw/features
mkdir -p $OUT

snap() { for i in 1 2 3; do s=$($SSH "$P snap" 2>/dev/null) && [ -n "$s" ] && { echo "$s"; return 0; }; sleep 3; done; return 1; }
cool() {
  for i in $(seq 1 30); do
    t=$($SSH "vcgencmd measure_temp" | tr -dc '0-9.'); awk -v t="$t" 'BEGIN{exit !(t > 70)}' || return 0
    echo "  cooling (temp $t)"; sleep 20
  done
}
files() {
  local b=/out/trust/$1.fp; [ "${MODE:-bridge}" = routed ] && b=$b.rt
  f=$b.pcap; c=$b.cache
  n=$($G tcpprep --print-stats=$c 2>/dev/null | awk '/Total packets/{print $3}')
}
warm() {
  $G sh -c "tcpreplay -i $LAN -I $WAN.20 -c $c --pps=10000 --loop=0 $f > /dev/null 2>&1" &
  sleep $(( n / 10000 + 3 ))
}
unwarm() { $G pkill -x tcpreplay; wait 2> /dev/null; sleep 2; }
pi_start() {  # pi_start <workload> <slice>
  local e="MODE=${MODE:-bridge} PROTECTION=ids" r
  [ $1 = T ] || e="$e GW=/tmp/wncgw/featwrap/wnc-gw FEATS=$FD/$1.toml"
  $SSH "sudo mkdir -p $FO; sudo mountpoint -q $FO || sudo mount -t tmpfs -o size=512m,mode=0750 wncgw-features $FO; sudo find $FO -mindepth 1 -delete"
  r=$($SSH "sudo $e bash ~/ids_inline/planb_pi.sh start full 1 0" | tail -1)
  echo "  $r"; case "$r" in ready*) ;; *) return 1 ;; esac
  $SSH "sudo grep -c '^\[\[features\]\]' /tmp/wncgw/planb/setting.toml; sudo grep -E 'feature program' /tmp/wncgw/planb/run.log | cut -c1-200" | sed 's/^/  /'
  files $2; warm
  hops=; [ "${MODE:-bridge}" = routed ] && hops=hops
  echo "  $($SSH "$P trust_flows /home/wnc/cpu_alloc/trust/$2.fp.flows $hops")"
  unwarm
}
gwns() {  # CPU time of all wnc-gw threads (ns, /proc/<pid>/task/*/schedstat); its eBPF programs run in softirq and are not in here
  $SSH 'p=$(pgrep -x wnc-gw | head -1); [ -n "$p" ] && cat /proc/$p/task/*/schedstat | awk "{s += \$1} END{print s + 0}" || echo 0'
}
pi_stop() { $SSH "sudo bash ~/ids_inline/planb_pi.sh stop" | sed 's/^/  /'; }
point() {
  local rate=$1; shift
  cool
  s0=$(snap) || { echo "$* pps=$rate invalid=snap0" >> $OUT/$KVL; return 1; }
  local g0=$(gwns) loop=$(( (5 * rate + n - 1) / n )) lo=""
  [ $loop -gt 1 ] && lo="--loop=$loop"
  $G tcpreplay -i $LAN -I $WAN.20 -c $c --pps=$rate $lo $f > $OUT/tcpreplay.txt 2>&1
  sleep 2
  local g1=$(gwns)
  s1=$(snap) || { echo "$* pps=$rate invalid=snap1" >> $OUT/$KVL; return 1; }
  line=$(python3 -I $CA/alloc.py diff "$s0" "$s1" $OUT/tcpreplay.txt "$@" pps=$rate loop=$loop)
  line="$line gw_ns=$((g1 - g0))"
  echo "$line" >> $OUT/$KVL
  echo "  $(echo "$line" | grep -o -E ' (actual_pps|cap_loss_pct|copy_loss_pct|us_per_pkt|util1|temp)=[^ ]*' | tr '\n' ' ')"
}
block() {  # block <name> <program> <entry> <definition> [interval]
  printf '\n[[features]]\nname = "%s"\nprogram = "%s/%s"\nentry = "%s"\ndefinition = "%s/%s"\nhook = "tc-egress"\n' $1 $FD $2 $3 $FD $4
  [ -n "$5" ] && printf 'interval = %s\n' $5
}

case "$1" in
deploy)
  T=$(mktemp -d); trap 'rm -rf $T' EXIT
  cp $EX/shared_prog/target/bpfel-unknown-none/release/feature-examples $T/shared.o
  cp $EX/flowend/target/bpfel-unknown-none/release/flowend $T/flowend.o
  cp $EX/connend/target/bpfel-unknown-none/release/feature-connend $T/connend.o
  cp $EX/window/target/bpfel-unknown-none/release/feature-window $T/window.o
  cp $EX/perpacket/perpacket.json $EX/firstn/firstn.json $EX/ladder/ladder.json $EX/timewindow/timewindow.json $EX/window/windows.json $EX/connend/conns.json $T/
  cp $EX/flowend/ended.json $T/fl_ended.json; cp $EX/flowend/open.json $T/fl_open.json; cp $EX/connend/ended.json $T/ce_ended.json
  block perpacket shared.o perpacket perpacket.json > $T/Pp.toml
  block firstn shared.o firstn firstn.json > $T/Fn.toml
  block ladder shared.o ladder ladder.json > $T/Ld.toml
  block timewindow shared.o timewindow timewindow.json 10 > $T/Tw.toml
  { block flowend_ended flowend.o flowend_tc fl_ended.json; block flowend_open flowend.o flowend_tc fl_open.json; } > $T/Fl.toml
  { block connend_ended connend.o connend_tc ce_ended.json; block connend_conns connend.o connend_tc conns.json; } > $T/Ce.toml
  block window window.o window10_tc windows.json > $T/Wn.toml
  cp $HERE/wnc-gw-feat $HERE/feat_stats.py $T/
  (cd $T && sha256sum * > SHA256SUMS)
  $SSH "sudo rm -rf $FD /tmp/wncgw/featwrap; mkdir -p /tmp/wncgw/featup"
  scp -q $T/* $PI:/tmp/wncgw/featup/
  $SSH "cd /tmp/wncgw/featup && sha256sum -c --quiet SHA256SUMS && sudo mkdir -p $FD /tmp/wncgw/featwrap && \
    sudo install -o root -g root -m 755 wnc-gw-feat /tmp/wncgw/featwrap/wnc-gw && sudo install -o root -g root -m 644 feat_stats.py /tmp/wncgw/ && \
    sudo install -o root -g root -m 644 *.o *.json *.toml $FD/ && rm -rf /tmp/wncgw/featup && ls -la $FD /tmp/wncgw/featwrap"
  ;;
sweep)
  wl=$2; s=$3; round=$4
  echo "$(date -u +%T) sweep $wl $s round=$round mode=${MODE:-bridge}"
  pi_start $wl $s || { echo "$(date -u +%T) start failed"; $SSH "sudo tail -5 /tmp/wncgw/planb/run.log" | sed 's/^/  /'; pi_stop > /dev/null; exit 1; }
  $SSH "$P place I1" > /dev/null
  files $s
  fails=0
  for rate in $FAST_RATES; do
    point $rate exp=$EXP mode=${MODE:-bridge} workload=$wl protection=ids slice=$s pcap=$s.fp placement=I1 round=$round || continue
    l=$(tail -1 $OUT/$KVL | grep -o 'cap_loss_pct=[^ ]*' | cut -d= -f2)
    if awk -v l="$l" 'BEGIN{exit !(l > 1)}'; then fails=$((fails + 1)); [ $fails -ge 2 ] && break; else fails=0; fi
  done
  echo "  nft: $($SSH "sudo ip netns exec wgw nft list table inet wnc_gw" | awk '/chain (forward|ids) /{c = $2} /packets/{for (i = 1; i < NF; i++) if ($i == "packets") printf "%s:%s ", c, $(i + 1)}')"
  $SSH "sudo grep -iE ' (WARN|ERROR) ' /tmp/wncgw/planb/run.log | grep -v 'traffic is inspected' | tail -5 | cut -c1-220" | sed 's/^/  log: /'
  if [ $wl != T ]; then
    $SSH "sudo python3 -I /tmp/wncgw/feat_stats.py $FO; ps -o rss=,comm= -C wnc-gw" | while read -r l; do
      echo "  feat: $l"
      case "$l" in name=*) echo "exp=$EXP mode=${MODE:-bridge} workload=$wl slice=$s round=$round $l" >> $OUT/$STATS ;; esac
    done
  fi
  pi_stop
  $SSH "$P place A0" > /dev/null
  ;;
phase)
  m=$2; s=$3; round=$4
  cur=$($SSH "sudo ip netns exec wgw ip -br link show br0 > /dev/null 2>&1 && echo bridge || echo routed")
  $SSH "sudo ip netns list | grep -q wgw" || cur=none
  [ "$cur" = "$m" ] || bash $CA/alloc_run.sh mode $m
  for w in $(printf '%s\n' $WORKLOADS | shuf); do MODE=$m bash "$0" sweep $w $s $round; done
  echo "PHASE $m $s $round DONE $(date -u +%FT%TZ)"
  ;;
all)
  for p in bridge:C17_Benign bridge:S_m60 routed:C17_Benign routed:S_m60; do
    for r in 1 2; do bash "$0" phase ${p%%:*} ${p##*:} $r; done
  done
  echo "ALL DONE $(date -u +%FT%TZ)"
  ;;
*) sed -n '2,20p' "$0"; exit 2 ;;
esac
