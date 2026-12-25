#!/bin/bash
# evaluate.py over a big conn.log.labeled (or - for stdin) in N processes. Usage: evaluate_parallel.sh <N> <conn|-> <out.json> <evaluate.py options...>
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd); n=$1 conn=$2 out=$3; shift 3
rm -f "${out:?}".part.*
opts=$(printf '%q ' "$@")
cat -- "$([ "$conn" = - ] && echo /dev/stdin || echo "$conn")" | split -n "r/$n" --filter="python3 -I '$D/evaluate.py' /dev/stdin \"\$FILE\" $opts > /dev/null" - "$out.part."
python3 -I "$D/evaluate.py" --merge "$out" "$out".part.*
rm -f "${out:?}".part.*
