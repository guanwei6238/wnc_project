#!/bin/bash
# Runs the given scenarios (default: all) one after another and prints a summary.
# Usage (inside the container): run.sh [scenario...]
cd "$(dirname "$0")"
scenarios=("$@")
[ ${#scenarios[@]} -gt 0 ] || scenarios=(scenarios/*.sh)
failed=0
for s in "${scenarios[@]}"; do
	s=scenarios/$(basename "$s" .sh).sh
	echo "== $s"
	bash "$s"
	case $? in
	0) ;;
	4) echo "  (skipped)" ;;
	*) failed=$((failed + 1)) ;;
	esac
done
echo "== $failed of ${#scenarios[@]} scenarios failed"
[ "$failed" = 0 ]
