#!/bin/bash
# Runs the integration scenarios in one privileged container of the wnc-lab-gw image (Suricata 8.0.7,
# nft, iproute2). Every scenario builds its own network namespaces inside the container, so the
# host's network is not touched; the host kernel is shared, so modules the kernel loads on demand
# (nft_queue, nfnetlink_log, ...) stay loaded afterwards. Needs the musl debug build:
#   cargo build --target x86_64-unknown-linux-musl
# Usage (in security_gateway/): bash tests/integration/run_docker.sh [scenario...]
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd)
BIN=$D/../../target/x86_64-unknown-linux-musl/debug
[ -x "$BIN/wnc-gw" ] || { echo "error: build wnc-gw for x86_64-unknown-linux-musl first" >&2; exit 1; }
exec docker run --rm --privileged --entrypoint bash \
	-v "$D/../../src/features/check/tests/fixture:/fixture:ro" \
	-v "$BIN:/opt/sg:ro" -v "$D:/it:ro" -v /lib/modules:/lib/modules:ro \
	"${IMAGE:-wnc-lab-gw:latest}" /it/run.sh "$@"
