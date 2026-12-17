#!/usr/bin/env bash
# Compare builds (or settings) of cocoon on the perf workloads: alternating
# runs, each from a fresh snapshot restore.
#
#   perf/ab.sh TAG REPS "WORKLOAD..." LABEL=BINARY[@SNAPSHOT] [LABEL=BINARY...]
#
#   perf/ab.sh limits 5 "writes spaces" old=/tmp/cocoon-old new=/tmp/cocoon-new
#
# Runs go rep by rep, and the order of the builds flips on every rep, so drift
# in the machine's other load falls on all of them alike. Give one binary two
# labels to see the noise. Results go to $RUN_DIR/results/TAG, one JSON file a
# run; perf/abstat summarises them.
#
# Environment: everything run-cocoon.sh takes, and
#   DUR, WARMUP   measured time and warmup per run (default 20s, 5s)
#   LOAD_CPUS     taskset CPU list for loadgen and plcstub
#   LOADGEN_FLAGS extra loadgen flags
#   COCOON_ENV    extra environment for every build
#   ENV_<LABEL>   for that build, instead of COCOON_ENV
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
[[ $# -ge 4 ]] || { sed -n '2,23p' "$0"; exit 2; }
TAG=$1 REPS=$2 WORKLOADS=$3
shift 3
export PERF_DIR=${PERF_DIR:-/tmp/cocoon-perf} RUN_DIR=${RUN_DIR:-/tmp/cocoon-perf}
PORT=${PORT:-2583} PLC_PORT=${PLC_PORT:-2582} METRICS_PORT=${METRICS_PORT:-2584}
OUT=$RUN_DIR/results/$TAG
# Read once: run() exports COCOON_ENV, and a build without its own ENV_<LABEL>
# must not inherit the one before it.
DEFAULT_ENV=${COCOON_ENV:-}
mkdir -p "$OUT"
pin=()
[[ -n ${LOAD_CPUS:-} ]] && pin=(taskset -c "$LOAD_CPUS")

run() {
	local label=$1 bin=$2 snap=$3 w=$4 rep=$5 envvar="ENV_$1"
	export COCOON_BIN=$bin COCOON_ENV=${!envvar-$DEFAULT_ENV}
	"$HERE/run-cocoon.sh" restore "$snap" >/dev/null
	: >"$RUN_DIR/cocoon.log"
	"$HERE/run-cocoon.sh" start >/dev/null
	local warm=${WARMUP:-5s}
	[[ $w == firehose ]] && warm=0s # catching up from cursor 1 is what it measures
	"${pin[@]}" "$PERF_DIR/bin/loadgen" -workload "$w" -warmup "$warm" -duration "${DUR:-20s}" \
		-pds "http://127.0.0.1:$PORT" -plc "http://127.0.0.1:$PLC_PORT" -metrics "http://127.0.0.1:$METRICS_PORT" \
		-seed "$PERF_DIR/state/seed.json" -server-pid "$(cat "$RUN_DIR/cocoon.pid")" -wal "$PERF_DIR/state/data/cocoon.db-wal" \
		-out "$OUT/$label,$w,$rep.json" ${LOADGEN_FLAGS:-} 2>&1 | grep '^==' | sed "s/^/[$label #$rep] /"
}

builds=("$@")
for rep in $(seq 1 "$REPS"); do
	for w in $WORKLOADS; do
		order=("${builds[@]}")
		if ((rep % 2 == 0)); then
			order=()
			for b in "${builds[@]}"; do order=("$b" "${order[@]}"); done
		fi
		for b in "${order[@]}"; do
			label=${b%%=*} rest=${b#*=}
			snap=${rest#*@}
			[[ $snap == "$rest" ]] && snap=base
			run "$label" "${rest%@*}" "$snap" "$w" "$rep"
		done
	done
done
"$HERE/run-cocoon.sh" stop
"$PERF_DIR/bin/abstat" "$OUT"
