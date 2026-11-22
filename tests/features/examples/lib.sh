# lib.sh — shared steps for the example feature programs (source it)
#   build_prog: compiles shared_prog/ like security_gateway/build.rs, plus -Ctarget-cpu=v3 (atomic fetch-and-add)
#   push KIND FILE...: copies prog.o and FILEs to wnc-gw:/tmp/feat-KIND/
#   write_toml KIND CONF NAME:ENTRY:DEFINITION:HOOK...: writes /tmp/feat-KIND/KIND.toml from /etc/wnc-gw/CONF.toml
EX=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
GW="docker exec wnc-gw"
B=/opt/sg/wnc-gw
OBJ=$EX/shared_prog/target/bpfel-unknown-none/release/feature-examples
DATA=${DATA:-$HOME/datasets/feature_align}

build_prog() {
  (cd "$EX/shared_prog" && env -u RUSTC -u RUSTC_WRAPPER CARGO_ENCODED_RUSTFLAGS=$'-Cdebuginfo=2\x1f-Clink-arg=--btf\x1f-Ctarget-cpu=v3' \
    rustup run nightly-2026-11-13 cargo build --quiet --release --target bpfel-unknown-none -Z build-std=core)
}

push() {
  local kind=$1; shift
  $GW mkdir -p /tmp/feat-$kind
  docker cp "$OBJ" wnc-gw:/tmp/feat-$kind/prog.o > /dev/null
  for f in "$@"; do docker cp "$f" wnc-gw:/tmp/feat-$kind/ > /dev/null; done
  $GW sh -c "chmod 644 /tmp/feat-$kind/*; chown root:root /tmp/feat-$kind/*"
}

write_toml() {
  local kind=$1 conf=$2; shift 2
  local spec name entry def hook interval
  $GW cp /etc/wnc-gw/$conf.toml /tmp/feat-$kind/$kind.toml
  for spec in "$@"; do
    IFS=: read -r name entry def hook interval <<< "$spec"
    $GW sh -c "printf '\n[[features]]\nname = \"%s\"\nprogram = \"/tmp/feat-$kind/prog.o\"\nentry = \"%s\"\ndefinition = \"/tmp/feat-$kind/%s\"\nhook = \"%s\"\n' $name $entry $def $hook >> /tmp/feat-$kind/$kind.toml"
    [ -n "$interval" ] && $GW sh -c "echo 'interval = $interval' >> /tmp/feat-$kind/$kind.toml"
  done
  $GW chmod 644 /tmp/feat-$kind/$kind.toml
}
