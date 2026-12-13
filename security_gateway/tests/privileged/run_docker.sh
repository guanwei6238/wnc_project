#!/bin/bash
# run_docker.sh — run wnc-gw's ignored unit tests (the ones that need CAP_BPF and CAP_NET_ADMIN) in a
# container that has only those two capabilities, like the privd will (no CAP_PERFMON, no CAP_SYS_ADMIN).
# Usage: bash run_docker.sh [test name filter, e.g. datapath::ingress]
# Exit code is the test binary's: 0 when every test passed.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TARGET=x86_64-unknown-linux-musl
IMAGE=${IMAGE:-wnc-lab-gw:latest}

BIN=$(cd "$ROOT" && cargo test --lib --no-run --target $TARGET --message-format=json 2>/dev/null |
  python3 -c 'import json,sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m["target"]["kind"] == ["lib"] and m.get("executable"):
        print(m["executable"])')
[ -n "$BIN" ] || { echo "error: cannot build the test binary" >&2; exit 1; }

docker run --rm --entrypoint /t -e COST_ROUNDS -e COST_PARTS -e SPEC_STATS -e SPEC_CASES -e SPEC_TIMES --cap-drop ALL --cap-add BPF --cap-add NET_ADMIN \
  -v "$BIN":/t:ro "$IMAGE" --ignored --test-threads=1 "$@"
