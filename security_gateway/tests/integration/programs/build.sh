#!/usr/bin/env bash
# Rebuilds pinned.o and ring.o, the feature programs scenarios/pinned.sh and
# scenarios/feature_starve.sh load. Needs the same toolchain as gw-ebpf: rustup nightly-2026-11-13
# with rust-src, and bpf-linker.
set -euo pipefail
cd "$(dirname "$0")"
target=$(mktemp -d)
trap 'rm -rf "$target"' EXIT
env -u RUSTC -u RUSTC_WRAPPER CARGO_ENCODED_RUSTFLAGS=$'-Cdebuginfo=2\x1f-Clink-arg=--btf' \
  rustup run nightly-2026-11-13 cargo build --quiet --release --target bpfel-unknown-none -Z build-std=core --target-dir "$target"
for name in pinned ring; do cp "$target/bpfel-unknown-none/release/$name" "$name.o"; done
ls -l pinned.o ring.o
