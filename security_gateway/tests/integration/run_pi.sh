#!/bin/bash
# Runs the integration scenarios on the Pi, which has no Docker: a private mount namespace gives them
# /it, /opt/sg, /fixture and empty copies of /var/log/wnc-gw and /run/wnc-gw, so the Pi's own files
# are not touched. The scenarios build their own network namespaces; eth0 and eth1 are not used.
# Before: stop suricata.service, and `sudo modprobe br_netfilter` for the bridge scenarios (unload
# it afterwards with rmmod, never modprobe -r). Copy to $SRC (default /tmp/sgt) on the Pi:
#   $SRC/wnc-gw      target/aarch64-unknown-linux-musl/release/wnc-gw
#   $SRC/fixture.o   src/features/check/tests/fixture/fixture.o
#   $SRC/it/         this directory
# LOGDIR=<directory> puts /var/log/wnc-gw on that directory (for example on the SD card) instead of a
# tmpfs. Usage (on the Pi):
#   sudo [LOGDIR=...] bash run_pi.sh [scenario...]          the scenarios, as run_docker.sh
#   sudo [LOGDIR=...] bash run_pi.sh -- COMMAND [ARG...]    another command in the same environment
SRC=${SRC:-/tmp/sgt}
modprobe nf_conntrack
mkdir -p /it /opt/sg /fixture /it-bpffs /var/log/wnc-gw /run/wnc-gw
SRC=$SRC unshare -m bash -c '
	mount --make-rprivate /
	mount --bind "$SRC/it" /it
	mount -t tmpfs tmpfs /opt/sg && cp "$SRC/wnc-gw" /opt/sg/
	mount -t tmpfs tmpfs /fixture && cp "$SRC/fixture.o" /fixture/
	if [ -n "$LOGDIR" ]; then mkdir -p "$LOGDIR" && mount --bind "$LOGDIR" /var/log/wnc-gw; else mount -t tmpfs -o size=600m tmpfs /var/log/wnc-gw; fi
	mount -t tmpfs tmpfs /run/wnc-gw
	if [ "$1" = -- ]; then shift; "$@"; else bash /it/run.sh "$@"; fi' _ "$@"
status=$?
rmdir /it /opt/sg /fixture /it-bpffs 2> /dev/null
exit $status
