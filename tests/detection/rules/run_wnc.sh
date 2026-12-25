#!/bin/bash
# wnc.rules alone over one pcap (file, or - for stdin), with the stream settings wnc-gw forces. Usage: run_wnc.sh <pcap|-> <out dir> <HOME_NET> [extra suricata args]
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd); pcap=$1 out=$2 home=$3; shift 3
rm -rf "${out:?}"; mkdir -p "$out"
ext='!$HOME_NET'; [ "$home" = any ] && ext=any
args=(--user 1000:1000 --memory 3g -v "$HOME/datasets/detection/rules:/rules:ro" -v "$D:/wnc:ro" -v "$out:/out")
if [ "$pcap" = - ]; then in=/dev/stdin; args+=(-i); else in=/p.pcap; args+=(-v "$pcap:/p.pcap:ro"); fi
docker run --rm "${args[@]}" wnc-suricata8 suricata -v -c /rules/detect_stats.yaml -S /wnc/wnc.rules --runmode single \
	--set unix-command.enabled=no --set stream.midstream=true --set stream.midstream-policy=ignore -k none --set "vars.address-groups.HOME_NET=$home" --set "vars.address-groups.EXTERNAL_NET=$ext" \
	"$@" -r "$in" -l /out > "$out/run.log" 2>&1
