#!/usr/bin/env bash
# Measure many kinds of requests on one start of each server, for the table of
# lines.py. ab.sh starts a server for each workload; that is cleaner, but takes
# too long for two dozen. Run it through pt.sh, which starts the AppView stub:
#
#   perf/net.sh env BY=lines.sh perf/pt.sh TAG ROUNDS "LINE..." LABEL=BINARY[@SNAPSHOT]...
#
# LINE is NAME|WORKLOAD|CLIENTS[|FLAG...], e.g. getBlob|pt:getblob|32|-blob-bytes=500000.
# The lines run in the order given, so put those that write last. The order of the
# builds flips every round.
#
# Environment: everything ab.sh takes, and
#   ONLY_<LABEL>  extended regular expression: that build runs only the lines whose name matches
#   HOOK          command to run on each server when it has started, with LABEL as its argument
#
# RUN_DIR/results/TAG/machine.tsv says for each line what the whole machine did meanwhile:
# LABEL,LINE,CLIENTS,ROUND, seconds, load, MHz, MB/s written to all disks, flushes a second,
# ms a flush, MB that the server read twice, MB/s taken back from all page caches, how busy
# the sibling threads of the server's cores were in %, and those cores.
# A build that is there twice, the second time as same or LABELagain, tells lines.py which
# rounds were steady enough to count.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
[[ $# -ge 4 ]] || { sed -n '2,17p' "$0"; exit 2; }
TAG=$1 REPS=$2 LINES_=$3
shift 3
export PERF_DIR=${PERF_DIR:-/tmp/cocoon-perf} RUN_DIR=${RUN_DIR:-/tmp/cocoon-perf}
LOG_DIR=${LOG_DIR:-$RUN_DIR}
PORT=${PORT:-2583} PLC_PORT=${PLC_PORT:-2582} METRICS_PORT=${METRICS_PORT:-2584}
OUT=$RUN_DIR/results/$TAG KEEP=$RUN_DIR/keep.json
DEFAULT_ENV=${COCOON_ENV:-} DEFAULT_REF_ENV=${REF_ENV:-}
mkdir -p "$OUT"
pin=()
[[ -n ${LOAD_CPUS:-} ]] && pin=(taskset -c "$LOAD_CPUS")

# machine prints the load, the disks' sectors read and written, flushes and milliseconds spent
# in them, pages that the server under a MEM_LIMIT had to read again as the kernel had taken
# them back, pages taken back on the whole machine, how long the server's cores and their
# sibling threads were busy and there at all, each summed since the start, and the time.
own=$(taskset -c "${CPUS:-0}" sh -c "sed -n 's/^Cpus_allowed_list:\t//p' /proc/self/status" | tr , '\n' | while IFS=- read -r a b; do seq "$a" "${b:-$a}"; done | paste -sd' ')
siblings=$(for c in $own; do tr ',-' '\n' <"/sys/devices/system/cpu/cpu$c/topology/thread_siblings_list" | grep -vx "$c"; done | paste -sd' ')
machine() {
	awk '{ load = $1 } END { printf "%s ", load }' /proc/loadavg
	awk '$3 ~ /^nvme[0-9]+n[0-9]+$/ { r += $6; w += $10; f += $19; ms += $20 } END { printf "%d %d %d %d ", r, w, f, ms }' /proc/diskstats
	awk '$1 == "workingset_refault_file" { n = $2 } END { printf "%d ", n }' "/cgroup/perf-$(hostname)/memory.stat" 2>/dev/null || printf '0 '
	awk -v own=" $own " -v siblings=" $siblings " '/^cpu[0-9]/ {
		c = " " substr($1, 4) " "; b = $2 + $3 + $4 + $7 + $8 + $9; t = b + $5 + $6
		if (index(siblings, c)) { sb += b; st += t }
		if (index(own, c)) { ob += b; ot += t }
	} END { printf "%d %d %d %d ", sb, st, ob, ot }' /proc/stat
	awk '$1 == "pgsteal_kswapd" || $1 == "pgsteal_direct" { n += $2 } END { printf "%d ", n }' /proc/vmstat
	date +%s.%N
}

run() {
	local label=$1 bin=$2 snap=$3 rep=$4 envvar="ENV_$1" onlyvar="ONLY_$1"
	local server=run-cocoon.sh name=cocoon wal=$PERF_DIR/state/data/cocoon.db-wal metrics=http://127.0.0.1:$METRICS_PORT
	if [[ $bin == ref ]]; then
		server=run-ref.sh name=ref wal=$PERF_DIR/state/data/sequencer.sqlite-wal metrics=
		export REF_ENV=${!envvar-$DEFAULT_REF_ENV}
		[[ $REF_ENV != *GC_FILE=* ]] || metrics=file:$(sed 's/.*GC_FILE=\([^ ]*\).*/\1/' <<<"$REF_ENV")
	else
		export COCOON_BIN=$bin COCOON_ENV=${!envvar-$DEFAULT_ENV}
	fi
	"$HERE/$server" restore "$snap" >/dev/null
	rm -f "$KEEP"
	[[ -n ${MEM_LIMIT:-} ]] || "${pin[@]}" find -L "$PERF_DIR/state/data" -type f -exec cat {} + >/dev/null # warm
	: >"$LOG_DIR/$name.log"
	"$HERE/$server" start >/dev/null
	if [[ $name == cocoon ]] && grep -qE 'fdatasync"?[:=]false' "$LOG_DIR/cocoon.log"; then
		echo "$bin was built without CGO_CFLAGS=\"-g -O2 -DHAVE_FDATASYNC=1\", which released builds have" >&2
		"$HERE/$server" stop
		exit 1
	fi
	if [[ $name == cocoon ]] && grep -q 'with system calls of its own' "$LOG_DIR/cocoon.log"; then
		echo "$bin runs without the layer that puts the WAL's pages together: its writes cost more than they should" >&2
		"$HERE/$server" stop
		exit 1
	fi
	local pid
	pid=$(cat "$RUN_DIR/$name.pid")
	echo "[$label #$rep] on CPUs $(for t in /proc/"$pid"/task/*/status; do sed -n 's/^Cpus_allowed_list:\t//p' "$t"; done | sort | uniq -c | tr -s ' \n' ' ')"
	[[ -z ${HOOK:-} ]] || $HOOK "$label"
	local line
	for line in $LINES_; do
		local part
		IFS="|" read -ra part <<<"$line"
		[[ -z ${!onlyvar:-} || ${part[0]} =~ ${!onlyvar} ]] || continue
		local before clock
		before=$(machine)
		{ sleep 2; awk -F: -v cpu="${CPUS%%[-,]*}" '/^processor/ { p = $2 + 0 } /^cpu MHz/ && p == cpu { printf "%d", $2 }' /proc/cpuinfo >"$RUN_DIR/clock"; } & clock=$!
		"${pin[@]}" "$PERF_DIR/bin/loadgen" -workload "${part[1]}" -concurrency "${part[2]}" -warmup "${WARMUP:-1s}" -duration "${DUR:-5s}" \
			-pds "http://127.0.0.1:$PORT" -plc "http://127.0.0.1:$PLC_PORT" -metrics "$metrics" -keep "$KEEP" \
			-seed "$PERF_DIR/state/seed.json" -server-pid "$pid" -wal "$wal" \
			-out "$OUT/$label,${part[0]},${part[2]},$rep.json" ${LOADGEN_FLAGS:-} "${part[@]:3}" >"$RUN_DIR/line.log" 2>&1 ||
			{ echo "[$label #$rep] ${part[0]} ${part[2]}: NOT MEASURED"; tail -2 "$RUN_DIR/line.log" | cut -c1-300; continue; }
		wait "$clock"
		awk -v OFS='\t' -v line="$label,${part[0]},${part[2]},$rep" -v clock="$(cat "$RUN_DIR/clock")" \
			'{ s = $24 - $12; f = $16 - $4
				print line, s, $13, clock, ($15 - $3) / 2048 / s, f / s, f ? ($17 - $5) / f : 0, ($18 - $6) / 256, ($23 - $11) / 256 / s,
					($20 == $8 ? 0 : 100 * ($19 - $7) / ($20 - $8)), ($22 == $10 ? 0 : 100 * ($21 - $9) / ($22 - $10)) }' \
			<<<"$before $(machine)" >>"$OUT/machine.tsv"
		grep '^==' "$RUN_DIR/line.log" | sed "s/^/[$label #$rep] ${part[0]} /" | cut -c1-200
	done
}

builds=("$@")
for rep in $(seq "${FROM:-1}" "$((${FROM:-1} + REPS - 1))"); do
	order=("${builds[@]}")
	if ((rep % 2 == 0)); then
		order=()
		for b in "${builds[@]}"; do order=("$b" "${order[@]}"); done
	fi
	for b in "${order[@]}"; do
		rest=${b#*=} snap=${b##*@}
		[[ $rest == *@* ]] || snap=base
		run "${b%%=*}" "${rest%@*}" "$snap" "$rep"
	done
done
"$HERE/run-cocoon.sh" stop
