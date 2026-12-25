#!/bin/bash
# CTU-SME-11 (Zenodo 7958259), one device: download in 6 ranges, check the md5, then unpack day by day; each pcap loses the packets
# captured twice, goes through every rule file and is deleted, so the local disk only holds one day. Labels and alerts stay.
# The archive stays in <archive dir> as 6 parts (cat <name>.p? | tar -xj); a second run only downloads what is missing.
# Usage: sme11.sh <device, e.g. Experiment-VM-Microsoft-Windows7AD-1> <archive dir> <out dir> <name=rules file>...
# Output: <out dir>/labels/.../conn.log.labeled and <out dir>/<day>/<name>/eve.json, for evaluate.py
set -euo pipefail
API=https://zenodo.org/api/records/7958259 K=6
if [ "$1" = --file ]; then   # called by tar for each file, content on stdin
	case $TAR_FILENAME in
	*/raw/*.pcap)
		day=$(basename "$(dirname "$(dirname "$TAR_FILENAME")")"); o=$SME_DIR/$day; mkdir -p "$o"; cat > "$o/raw.pcap"
		echo "$day $(stat -c%s "$o/raw.pcap") bytes, $(editcap -D 100 "$o/raw.pcap" "$o/dedup.pcap" 2>&1 | tail -1)"; rm -f "$o/raw.pcap"
		for r in $SME_RULES; do
			mkdir -p "$o/${r%%=*}"
			docker run --rm --user "$(id -u):$(id -g)" --memory 3g -v "$HOME/datasets/detection/rules:/rules:ro" -v "${r#*=}:/r.rules:ro" \
				-v "$o/dedup.pcap:/p.pcap:ro" -v "$o/${r%%=*}:/out" wnc-suricata8 suricata -v -c /rules/detect_stats.yaml -S /r.rules --runmode single \
				--set unix-command.enabled=no --set stream.midstream=true --set stream.midstream-policy=ignore -k none \
				--set 'vars.address-groups.HOME_NET=[192.168.1.0/24]' --set 'vars.address-groups.EXTERNAL_NET=!$HOME_NET' \
				-r /p.pcap -l /out > "$o/${r%%=*}/run.log" 2>&1 < /dev/null || echo "error: suricata failed: $day ${r%%=*}" &
		done; wait; rm -f "$o/dedup.pcap" ;;
	*/conn.log.labeled|*/http.log.labeled|*/labels.config|*/README.md) mkdir -p "$SME_DIR/labels/$(dirname "$TAR_FILENAME")"; cat > "$SME_DIR/labels/$TAR_FILENAME" ;;
	*) cat > /dev/null ;;
	esac
	exit 0
fi
n=CTU-SME-11_$1_v1.0.0.tar.bz2; mkdir -p "$2" "$3"; f=$2/$n; SME_DIR=$(realpath "$3"); shift 3
SME_RULES=; for r in "$@"; do SME_RULES+="${r%%=*}=$(realpath "${r#*=}") "; done; export SME_DIR SME_RULES
size=$(curl -sI "$API/files/$n/content" | tr -d '\r' | awk 'tolower($1)=="content-length:"{print $2}'); [ -n "$size" ]
part() {
	local a=$((size * $1 / K)) b=$((size * ($1 + 1) / K - 1)) p=$f.p$1 have
	for _ in $(seq 500); do
		have=$(stat -c%s "$p" 2>/dev/null || echo 0); [ $((a + have)) -gt $b ] && return 0
		curl -sfL --connect-timeout 20 --speed-limit 5000 --speed-time 60 -r $((a + have))-$b "$API/files/$n/content" >> "$p" || sleep 10
	done; return 1
}
for i in $(seq 0 $((K - 1))); do part $i & done; wait
want=$(curl -s $API | jq -r --arg n "$n" '.files[]|select(.key==$n)|.checksum' | cut -d: -f2)
[ "$(cat "$f".p? | md5sum | cut -d' ' -f1)" = "$want" ] || { echo "error: md5 mismatch, parts kept" >&2; exit 1; }
echo "md5 ok $want"
cat "$f".p? | tar -xjf - --to-command="bash $(realpath "$0") --file"
echo done
