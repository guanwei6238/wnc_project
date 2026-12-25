#!/bin/bash
# feat_run.sh — per-packet CPU on the Pi with real traffic: wnc-gw's built-in features (builtin_features, DECISIONS.md §25)
#   next to the same outputs from separate example programs; copied from tests/features/incore/pi/feat_run.sh on branch
#   incore-features (batch X: same rates, slices, snapshots, cooling and summary). Every workload runs main's wnc-gw
#   (release, deployed to /tmp/wncgw/builtin_exp/wnc-gw) through the wrapper wnc-gw-builtin, which puts the workload's
#   builtin_features line at the top of the setting.toml planb_pi.sh wrote (a top-level key) and appends the rest:
#   T    no feature                      S9   nine outputs from separate programs on tc-egress, each feature its own ELF
#                                             (perpacket, firstn, ladder, timewindow, window, flowend ended+open,
#                                             connend ended+conns; connend split as in main 80c4e77)
#   B9   the same nine as builtin_features
#   SFL / BFL   firstn + ladder separate / built in (firstn takes ladder's count)
#   SPT / BPT   perpacket + timewindow separate / built in (one last-seen map)
#   N9, NFL, NPT   as B9, BFL, BPT with the unshared build of wnc-gw (noshare.patch: perpacket and timewindow each keep
#               their own last-seen map, firstn its own count), to tell "in the core" apart from "sharing maps"
#   S9I  as S9 on tc-ingress (after the core program); only sees every packet when nothing is trusted (NOTRUST=1)
#   S3       perpacket + firstn + timewindow from separate programs, as S9
#   B3 / P3  perpacket + firstn + timewindow built in / the same three as feature specs (DECISIONS.md §26), which the
#            core program's spec interpreter runs (timewindow's spec read every 10 s, as the built-in one)
#   S<f> / B<f>  one feature alone, separate / built in: pp fn ld tw wn fl (ended+open) ce (ended+conns)
#   P<f>  one feature alone as a feature spec: ld wn fl ce (spec_examples/; fl writes ended records only: compare with Sfe, flowend
#        without its open output)
#   SG=<dir>: the security_gateway to take wnc-gw and the specs from; B* and P3 need commit 0425683 (built-in features were
#   removed after it)
#   KIND=gw (default fp): replay /out/trust/<slice>.gw (every packet that crosses the gateway, with SYN/FIN/RST) instead
#   of .fp; NOTRUST=1: do not trust the flows (everything is inspected); BPFSTATS=1: also record eBPF run time
# Prerequisites: as tests/features/examples/pi/feat_run.sh (Pi: pi_lab_mode.sh up 1000, suricata.service stopped,
#   ~/ids_inline/make_configs.sh, planb_pi.sh, ~/cpu_alloc/alloc_pi.sh, ~/cpu_alloc/trust/<slice>.fp.flows; laptop: wnc-gen
#   with eno2.20, /out/trust/<slice>.fp[.rt].{pcap,cache}); alloc_pi.sh trust_flows runs /tmp/wncgw/wnc-gw, which deploy
#   replaces with the same wnc-gw. Laptop builds: security_gateway release for aarch64-unknown-linux-musl, the examples, and
#   shared_prog's per-feature ELFs (--cfg only_<feature>; see ../README.md).
# Usage: bash feat_run.sh configs <dir> | deploy | sweep <workload> <slice> <round> | phase <bridge|routed> <slice> <round> | all
#   WORKLOADS="..." limits the workloads (default: all of the above)
# Results: $OUT/$KVL (one line per rate, exp=$EXP), $OUT/$STATS (one line per feature output per run of a workload)
LAN=${LAN:-enx9c69d3241bd9}; WAN=${WAN:-eno2}; PI=${PI:-wnc@10.254.254.2}
OUT=${OUT:-/home/sixsquare/datasets/throughput/builtin}; KVL=${KVL:-feat_builtin.kvl}; STATS=${STATS:-feat_builtin_stats.kvl}
EXP=${EXP:-fb}
HERE=$(cd "$(dirname "$0")" && pwd); IN=$(dirname "$HERE"); EX=$(cd "$IN/../examples" && pwd); CA=$(cd "$HERE/../../../cpu_alloc" && pwd)
SG=${SG:-$(cd "$HERE/../../../../security_gateway" && pwd)}
G="docker exec wnc-gen"
SSH="ssh -o ConnectTimeout=20 -o ServerAliveInterval=5 -o ServerAliveCountMax=6 $PI"
P="sudo bash ~/cpu_alloc/alloc_pi.sh"
WORKLOADS=${WORKLOADS:-"T S9 B9 SFL BFL SPT BPT"}
FAST_RATES=${FAST_RATES:-"20000 50000 80000 100000 120000 150000 180000 220000 260000 300000 350000 400000"}
FD=/tmp/wncgw/builtin_exp; FO=/var/log/wnc-gw/features
mkdir -p $OUT

snap() { for i in 1 2 3; do s=$($SSH "$P snap" 2>/dev/null) && [ -n "$s" ] && { echo "$s"; return 0; }; sleep 3; done; return 1; }
cool() {
  for i in $(seq 1 30); do
    t=$($SSH "vcgencmd measure_temp" | tr -dc '0-9.'); awk -v t="$t" 'BEGIN{exit !(t > 70)}' || return 0
    echo "  cooling (temp $t)"; sleep 20
  done
}
files() {
  local b=/out/trust/$1.${KIND:-fp}; [ "${MODE:-bridge}" = routed ] && b=$b.rt
  f=$b.pcap; c=$b.cache
  n=$($G tcpprep --print-stats=$c 2>/dev/null | awk '/Total packets/{print $3}')
}
warm() {
  $G sh -c "tcpreplay -i $LAN -I $WAN.20 -c $c --pps=10000 --loop=0 $f > /dev/null 2>&1" &
  sleep $(( n / 10000 + 3 ))
}
unwarm() { $G pkill -x tcpreplay; wait 2> /dev/null; sleep 2; }
pi_start() {  # pi_start <workload> <slice>
  local bin=$FD/wnc-gw; case $1 in N*) bin=$FD/noshare/wnc-gw ;; esac
  local e="MODE=${MODE:-bridge} PROTECTION=ids GW=$FD/wrap/wnc-gw GWBIN=$bin FEATS=$FD/$1.toml" r
  $SSH "sudo mkdir -p $FO; sudo mountpoint -q $FO || sudo mount -t tmpfs -o size=1g,mode=0750 wncgw-features $FO; sudo find $FO -mindepth 1 -delete"
  local layers=$($SSH "sudo findmnt -n $FO | wc -l"); [ "$layers" = 1 ] || { echo "  error: $layers tmpfs layers on $FO"; return 1; }
  local left=$($SSH "sudo find $FO -mindepth 1 | wc -l"); [ "$left" = 0 ] || { echo "  error: $left files left on $FO"; return 1; }
  r=$($SSH "sudo $e bash ~/ids_inline/planb_pi.sh start full 1 0" | tail -1)
  echo "  $r"; case "$r" in ready*) ;; *) return 1 ;; esac
  $SSH "sudo grep -cE '^\[\[(core\.)?features\]\]' /tmp/wncgw/planb/setting.toml; \
    sudo grep -E 'core ebpf program attached|feature program attached|feature map of the core' /tmp/wncgw/planb/run.log | cut -c1-240" | sed 's/^/  /'
  files $2; warm
  hops=; [ "${MODE:-bridge}" = routed ] && hops=hops
  if [ -n "$NOTRUST" ]; then echo "  not trusted"; else echo "  $($SSH "$P trust_flows /home/wnc/cpu_alloc/trust/$2.fp.flows $hops")"; fi
  MEMLOCK=$($SSH "sudo sh $FD/maps_mem.sh")
  unwarm
}
gwns() {
  $SSH 'p=$(pgrep -x wnc-gw | head -1); [ -n "$p" ] && cat /proc/$p/task/*/schedstat | awk "{s += \$1} END{print s + 0}" || echo 0'
}
bpfstat() {  # run_time_ns and run_cnt summed over every loaded program, then over the core program (name wnc_gw_ingress) only
  $SSH "sudo $FD/incore-bench stats" | awk '{n = ""; ns = 0; cnt = 0
    for (i = 1; i <= NF; i++) { split($i, kv, "="); if (kv[1] == "name") n = kv[2]; if (kv[1] == "run_time_ns") ns = kv[2]; if (kv[1] == "run_cnt") cnt = kv[2] }
    t += ns; c += cnt; if (n == "wnc_gw_ingress") { ct += ns; cc += cnt } } END{print t + 0, c + 0, ct + 0, cc + 0}'
}
pi_stop() { $SSH "sudo bash ~/ids_inline/planb_pi.sh stop" | sed 's/^/  /'; }
point() {
  local rate=$1; shift
  cool
  $SSH "sudo find $FO -name '*.jsonl.1' -delete"
  local b0= b1=
  [ -n "$BPFSTATS" ] && b0=$(bpfstat)
  s0=$(snap) || { echo "$* pps=$rate invalid=snap0" >> $OUT/$KVL; return 1; }
  local g0=$(gwns) loop=$(( (5 * rate + n - 1) / n )) lo=""
  [ $loop -gt 1 ] && lo="--loop=$loop"
  $G tcpreplay -i $LAN -I $WAN.20 -c $c --pps=$rate $lo $f > $OUT/tcpreplay.txt 2>&1
  sleep 2
  local g1=$(gwns)
  s1=$(snap) || { echo "$* pps=$rate invalid=snap1" >> $OUT/$KVL; return 1; }
  [ -n "$BPFSTATS" ] && b1=$(bpfstat)
  line=$(python3 -I $CA/alloc.py diff "$s0" "$s1" $OUT/tcpreplay.txt "$@" pps=$rate loop=$loop)
  line="$line gw_ns=$((g1 - g0))"
  line="$line fo_kb=$($SSH "sudo df --output=used -k $FO | tail -1" | tr -dc 0-9)"
  if [ -n "$BPFSTATS" ]; then
    read -r t0 c0 ct0 cc0 <<< "$b0"; read -r t1 c1 ct1 cc1 <<< "$b1"
    line="$line bpf_ns=$((t1 - t0)) bpf_runs=$((c1 - c0)) bpf_core_ns=$((ct1 - ct0)) bpf_core_runs=$((cc1 - cc0))"
  fi
  echo "$line" >> $OUT/$KVL
  echo "  $(echo "$line" | grep -o -E ' (actual_pps|cap_loss_pct|copy_loss_pct|us_per_pkt|util1|temp|bpf_ns)=[^ ]*' | tr '\n' ' ')"
}
block() {  # block <name> <program> <entry> <definition> [interval]: a separate program on tc-egress, as on 11-21
  printf '\n[[features]]\nname = "%s"\nprogram = "%s/%s"\nentry = "%s"\ndefinition = "%s/%s"\nhook = "tc-egress"\n' $1 $FD $2 $3 $FD $4
  [ -n "$5" ] && printf 'interval = %s\n' $5
}
builtin() {  # builtin <output...>: the builtin_features line
  local o=""; for x in "$@"; do o="$o, \"$x\""; done
  printf 'builtin_features = [%s]\n' "${o#, }"
}

case "$1" in
configs)  # configs <dir>: writes the programs, definitions and per-workload toml into <dir> (deploy copies them; for checking locally)
  T=$2; mkdir -p $T || exit 1
  ONLY=${ONLY:-/home/sixsquare/wnc_incore/tests/features/incore/prog/out}
  cp $SG/target/aarch64-unknown-linux-musl/release/wnc-gw $T/wnc-gw || exit 1
  for f in perpacket firstn ladder timewindow; do cp $ONLY/sep_only_$f.o $T/only_$f.o || exit 1; done
  cp $EX/flowend/target/bpfel-unknown-none/release/flowend $T/flowend.o || exit 1
  cp $EX/connend/target/bpfel-unknown-none/release/feature-connend $T/connend.o || exit 1
  cp $EX/window/target/bpfel-unknown-none/release/feature-window $T/window.o || exit 1
  cp $EX/perpacket/perpacket.json $EX/firstn/firstn.json $EX/ladder/ladder.json $EX/timewindow/timewindow.json \
    $EX/window/windows.json $EX/connend/conns.json $T/ || exit 1
  cp $EX/flowend/ended.json $T/fl_ended.json; cp $EX/flowend/open.json $T/fl_open.json; cp $EX/connend/ended.json $T/ce_ended.json
  : > $T/T.toml
  pp() { block perpacket only_perpacket.o perpacket perpacket.json; }
  fn() { block firstn only_firstn.o firstn firstn.json; }
  ld() { block ladder only_ladder.o ladder ladder.json; }
  tw() { block timewindow only_timewindow.o timewindow timewindow.json 10; }
  { pp; fn; ld; tw; block window window.o window10_tc windows.json
    block flowend_ended flowend.o flowend_tc fl_ended.json; block flowend_open flowend.o flowend_tc fl_open.json 1
    block connend_ended connend.o connend_tc ce_ended.json; block connend_conns connend.o connend_tc conns.json 1; } > $T/S9.toml
  builtin perpacket firstn ladder timewindow window flowend_ended flowend_open connend_ended connend_conns > $T/B9.toml
  { fn; ld; } > $T/SFL.toml
  builtin firstn ladder > $T/BFL.toml
  { pp; tw; } > $T/SPT.toml
  builtin perpacket timewindow > $T/BPT.toml
  cp $T/B9.toml $T/N9.toml; cp $T/BFL.toml $T/NFL.toml; cp $T/BPT.toml $T/NPT.toml
  sed 's/"tc-egress"/"tc-ingress"/' $T/S9.toml > $T/S9I.toml
  pp > $T/Spp.toml; fn > $T/Sfn.toml; ld > $T/Sld.toml; tw > $T/Stw.toml
  block window window.o window10_tc windows.json > $T/Swn.toml
  { block flowend_ended flowend.o flowend_tc fl_ended.json; block flowend_open flowend.o flowend_tc fl_open.json 1; } > $T/Sfl.toml
  { block connend_ended connend.o connend_tc ce_ended.json; block connend_conns connend.o connend_tc conns.json 1; } > $T/Sce.toml
  block flowend_ended flowend.o flowend_tc fl_ended.json > $T/Sfe.toml
  builtin perpacket > $T/Bpp.toml; builtin firstn > $T/Bfn.toml; builtin ladder > $T/Bld.toml; builtin timewindow > $T/Btw.toml
  builtin window > $T/Bwn.toml; builtin flowend_ended flowend_open > $T/Bfl.toml; builtin connend_ended connend_conns > $T/Bce.toml
  { pp; fn; tw; } > $T/S3.toml
  builtin perpacket firstn timewindow > $T/B3.toml
  for f in ladder window flowend connend; do
    [ -f $SG/spec_examples/$f.json ] || continue
    cp $SG/spec_examples/$f.json $T/spec_$f.json || exit 1
    case $f in ladder) w=Pld ;; window) w=Pwn ;; flowend) w=Pfl ;; connend) w=Pce ;; esac
    printf '\n[[features]]\nname = "%s"\nspec = "%s/spec_%s.json"\n' $f $FD $f > $T/$w.toml
  done
  for f in perpacket firstn timewindow; do cp $SG/builtin_features/$f/spec.json $T/spec_$f.json 2> /dev/null || cp $SG/spec_examples/$f.json $T/spec_$f.json || exit 1; done
  { printf '\n[[features]]\nname = "perpacket"\nspec = "%s/spec_perpacket.json"\n' $FD
    printf '\n[[features]]\nname = "firstn"\nspec = "%s/spec_firstn.json"\n' $FD
    printf '\n[[features]]\nname = "timewindow"\nspec = "%s/spec_timewindow.json"\ninterval = 10\n' $FD; } > $T/P3.toml
  # The unshared build and the bench (N* workloads, branch experiments) are optional now; a placeholder keeps deploy working.
  cp ${NOSHARE:-/tmp/claude-1000/s/962206538203/noshare/security_gateway/target/aarch64-unknown-linux-musl/release/wnc-gw} $T/wnc-gw-noshare 2>/dev/null || cp $T/wnc-gw $T/wnc-gw-noshare
  cp ${BENCH:-/tmp/claude-1000/s/962206538203/bench_main/target/aarch64-unknown-linux-musl/release/incore-bench} $T/incore-bench 2>/dev/null || : > $T/incore-bench
  cat > $T/maps_mem.sh <<'MEM'
# sum of fdinfo memlock over the BPF maps wnc-gw holds
p=$(pgrep -x wnc-gw | head -1); s=0
for f in /proc/$p/fd/*; do
  [ "$(readlink $f)" = "anon_inode:bpf-map" ] || continue
  s=$((s + $(awk '/^memlock:/{print $2}' /proc/$p/fdinfo/${f##*/})))
done
echo $s
MEM
  cp $HERE/wnc-gw-builtin $EX/pi/feat_stats.py $T/
  ;;
deploy)
  T=$(mktemp -d); trap 'rm -rf $T' EXIT
  bash "$0" configs $T || exit 1
  (cd $T && sha256sum * > SHA256SUMS)
  $SSH "sudo rm -rf $FD; mkdir -p /tmp/wncgw/builtinup"
  scp -q $T/* $PI:/tmp/wncgw/builtinup/
  $SSH "cd /tmp/wncgw/builtinup && sha256sum -c --quiet SHA256SUMS && sudo mkdir -p $FD/wrap && \
    sudo install -o root -g root -m 755 wnc-gw-builtin $FD/wrap/wnc-gw && sudo install -o root -g root -m 755 wnc-gw $FD/ && \
    sudo install -o root -g root -m 755 wnc-gw /tmp/wncgw/wnc-gw && sudo mkdir -p $FD/noshare && \
    sudo install -o root -g root -m 755 wnc-gw-noshare $FD/noshare/wnc-gw && sudo install -o root -g root -m 755 incore-bench $FD/ && \
    sudo install -o root -g root -m 644 feat_stats.py maps_mem.sh *.o *.json *.toml $FD/ && rm -rf /tmp/wncgw/builtinup && ls -la $FD $FD/wrap"
  ;;
sweep)
  wl=$2; s=$3; round=$4
  echo "$(date -u +%T) sweep $wl $s round=$round mode=${MODE:-bridge}"
  [ -n "$BPFSTATS" ] && $SSH "sudo sysctl -q kernel.bpf_stats_enabled=1"
  pi_start $wl $s || { echo "$(date -u +%T) start failed"; $SSH "sudo tail -5 /tmp/wncgw/planb/run.log" | sed 's/^/  /'; pi_stop > /dev/null; exit 1; }
  $SSH "$P place I1" > /dev/null
  files $s
  fails=0
  for rate in $FAST_RATES; do
    point $rate exp=$EXP mode=${MODE:-bridge} workload=$wl protection=ids slice=$s pcap=$s.${KIND:-fp} trusted=$([ -n "$NOTRUST" ] && echo 0 || echo 1) placement=I1 round=$round bpfstats=${BPFSTATS:-0} || continue
    l=$(tail -1 $OUT/$KVL | grep -o 'cap_loss_pct=[^ ]*' | cut -d= -f2)
    if awk -v l="$l" 'BEGIN{exit !(l > 1)}'; then fails=$((fails + 1)); [ $fails -ge 2 ] && break; else fails=0; fi
  done
  echo "  nft: $($SSH "sudo ip netns exec wgw nft list table inet wnc_gw" | awk '/chain (forward|ids) /{c = $2} /packets/{for (i = 1; i < NF; i++) if ($i == "packets") printf "%s:%s ", c, $(i + 1)}')"
  $SSH "sudo grep -iE ' (WARN|ERROR) ' /tmp/wncgw/planb/run.log | grep -v 'traffic is inspected' | tail -5 | cut -c1-220" | sed 's/^/  log: /'
  $SSH "sudo python3 -I $FD/feat_stats.py $FO; ps -o rss=,comm= -C wnc-gw" | while read -r l; do
    echo "  feat: $l"
    case "$l" in name=*) echo "exp=$EXP mode=${MODE:-bridge} workload=$wl slice=$s round=$round $l" >> $OUT/$STATS ;; esac
  done
  pi_stop
  $SSH "sudo grep -E 'feature program detached|core ebpf program detached' /tmp/wncgw/planb/run.log" | sed -E 's/.*detached //; s/"//g' | while read -r l; do
    case "$l" in feature=*) echo "exp=$EXP mode=${MODE:-bridge} workload=$wl slice=$s round=$round total=1 $l" >> $OUT/$STATS ;;
    prog_id=*) echo "exp=$EXP mode=${MODE:-bridge} workload=$wl slice=$s round=$round total=1 feature=_core memlock=$MEMLOCK $l" >> $OUT/$STATS ;; esac
  done
  [ -n "$BPFSTATS" ] && $SSH "sudo sysctl -q kernel.bpf_stats_enabled=0"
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
*) sed -n '2,29p' "$0"; exit 2 ;;
esac
