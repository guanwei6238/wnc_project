#!/usr/bin/env bash
# Rebuilds fixture.o, the eBPF object the feature check tests read (src/features/check/tests/program.rs).
# Needs the same toolchain as gw-ebpf: rustup nightly-2026-11-13 with rust-src, and bpf-linker.
set -euo pipefail
cd "$(dirname "$0")"
target=$(mktemp -d)
trap 'rm -rf "$target"' EXIT
env -u RUSTC -u RUSTC_WRAPPER CARGO_ENCODED_RUSTFLAGS=$'-Cdebuginfo=2\x1f-Clink-arg=--btf' \
  rustup run nightly-2026-11-13 cargo build --quiet --release --target bpfel-unknown-none -Z build-std=core --target-dir "$target"
cp "$target/bpfel-unknown-none/release/check-fixture" fixture.o
ls -l fixture.o
