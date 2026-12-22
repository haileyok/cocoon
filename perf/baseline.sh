#!/usr/bin/env bash
# Run each workload once from the same snapshot and print the summaries.
#
#   perf/baseline.sh [SNAPSHOT] [DURATION] [WORKLOADS...]
#
# Defaults: snapshot "base", 20s, all workloads. CPUS, GOMAXPROCS and
# PERF_DIR are passed through to run-cocoon.sh. Each workload starts from a
# fresh restore of the snapshot, so writes don't leak into later runs.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
PERF_DIR=${PERF_DIR:-/tmp/cocoon-perf}
SNAP=${1:-base}
DUR=${2:-20s}
shift $(($# < 2 ? $# : 2))
WORKLOADS=("$@")
[[ ${#WORKLOADS[@]} -gt 0 ]] || WORKLOADS=(writes sync-reads firehose spaces mixed)
TAG=${TAG:-$(date +%Y%m%d-%H%M%S)${CPUS:+-cpus$CPUS}}
mkdir -p /tmp/cocoon-perf/results

for w in "${WORKLOADS[@]}"; do
	"$HERE/run-cocoon.sh" restore "$SNAP" >/dev/null
	"$HERE/run-cocoon.sh" start >/dev/null
	"$PERF_DIR/bin/loadgen" -workload "$w" -duration "$DUR" -seed "$PERF_DIR/state/seed.json" \
		-out "/tmp/cocoon-perf/results/$TAG-$w.json" ${LOADGEN_FLAGS:-} 2>&1 | grep -v '^\s*$' | grep -v '^20[0-9][0-9]/'
done
"$HERE/run-cocoon.sh" stop
