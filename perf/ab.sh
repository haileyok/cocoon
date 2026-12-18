#!/usr/bin/env bash
# Compare builds (or settings) of cocoon on the perf workloads: alternating
# runs, each from a fresh snapshot restore.
#
#   perf/ab.sh TAG REPS "WORKLOAD..." LABEL=BINARY[@SNAPSHOT] [LABEL=BINARY...]
#
#   perf/ab.sh limits 5 "writes spaces" old=/tmp/cocoon-old new=/tmp/cocoon-new
#   perf/net.sh perf/ab.sh ratio 3 "creates" ref=ref@ref new=/path/cocoon@base ref2=ref@ref
#
# Runs go rep by rep, and the order of the builds flips on every rep, so drift
# in the machine's other load falls on all of them alike. Give one binary two
# labels to see the noise. Results go to $RUN_DIR/results/TAG, one JSON file a
# run; perf/abstat summarises them. The binary "ref" is the reference PDS
# (run-ref.sh); run both servers under net.sh then, so that they run alike.
#
# Environment: everything run-cocoon.sh takes, and
#   DUR, WARMUP   measured time and warmup per run (default 20s, 5s)
#   LOAD_CPUS     taskset CPU list for loadgen and plcstub
#   LOADGEN_FLAGS extra loadgen flags
#   COCOON_ENV    extra environment for every build
#   ENV_<LABEL>   for that build, instead of COCOON_ENV (or, for ref, REF_ENV)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
[[ $# -ge 4 ]] || { sed -n '2,26p' "$0"; exit 2; }
TAG=$1 REPS=$2 WORKLOADS=$3
shift 3
export PERF_DIR=${PERF_DIR:-/tmp/cocoon-perf} RUN_DIR=${RUN_DIR:-/tmp/cocoon-perf}
PORT=${PORT:-2583} PLC_PORT=${PLC_PORT:-2582} METRICS_PORT=${METRICS_PORT:-2584}
OUT=$RUN_DIR/results/$TAG
# Read once: run() exports COCOON_ENV, and a build without its own ENV_<LABEL>
# must not inherit the one before it.
DEFAULT_ENV=${COCOON_ENV:-} DEFAULT_REF_ENV=${REF_ENV:-}
mkdir -p "$OUT"
pin=()
[[ -n ${LOAD_CPUS:-} ]] && pin=(taskset -c "$LOAD_CPUS")

run() {
	local label=$1 bin=$2 snap=$3 w=$4 rep=$5 envvar="ENV_$1"
	local server=run-cocoon.sh name=cocoon wal=$PERF_DIR/state/data/cocoon.db-wal metrics=http://127.0.0.1:$METRICS_PORT
	if [[ $bin == ref ]]; then
		server=run-ref.sh name=ref wal=$PERF_DIR/state/data/sequencer.sqlite-wal metrics=
		export REF_ENV=${!envvar-$DEFAULT_REF_ENV}
	else
		export COCOON_BIN=$bin COCOON_ENV=${!envvar-$DEFAULT_ENV}
	fi
	"$HERE/$server" restore "$snap" >/dev/null
	: >"${LOG_DIR:-$RUN_DIR}/$name.log"
	"$HERE/$server" start >/dev/null
	if [[ $name == cocoon ]] && grep -qE 'fdatasync"?[:=]false' "${LOG_DIR:-$RUN_DIR}/cocoon.log"; then
		echo "$bin was built without CGO_CFLAGS=\"-g -O2 -DHAVE_FDATASYNC=1\", which released builds have" >&2
		"$HERE/$server" stop
		exit 1
	fi
	local warm=${WARMUP:-5s}
	[[ $w == firehose ]] && warm=0s # catching up from cursor 1 is what it measures
	"${pin[@]}" "$PERF_DIR/bin/loadgen" -workload "$w" -warmup "$warm" -duration "${DUR:-20s}" \
		-pds "http://127.0.0.1:$PORT" -plc "http://127.0.0.1:$PLC_PORT" -metrics "$metrics" \
		-seed "$PERF_DIR/state/seed.json" -server-pid "$(cat "$RUN_DIR/$name.pid")" -wal "$wal" \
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
