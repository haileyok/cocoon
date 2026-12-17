# What run-cocoon.sh and run-ref.sh share: where things are, the stub PLC
# directory, and snapshots. Sourced, not run.

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PERF_DIR=${PERF_DIR:-/tmp/cocoon-perf}
RUN_DIR=${RUN_DIR:-/tmp/cocoon-perf}
PORT=${PORT:-2583}
PLC_PORT=${PLC_PORT:-2582}
BIN=$PERF_DIR/bin
STATE=$PERF_DIR/state
SNAPS=$PERF_DIR/snapshots
mkdir -p "$BIN" "$STATE" "$SNAPS" "$RUN_DIR"

alive() { [[ -f $1 ]] && kill -0 "$(cat "$1")" 2>/dev/null; }

wait_http() {
	local url=$1
	for _ in $(seq 1 600); do
		curl -sf "$url" >/dev/null 2>&1 && return 0
		sleep 0.1
	done
	echo "timed out waiting for $url" >&2
	return 1
}

start_plc() {
	alive "$RUN_DIR/plc.pid" && return
	${LOAD_CPUS:+taskset -c $LOAD_CPUS} "$BIN/plcstub" -addr "127.0.0.1:$PLC_PORT" -log "$STATE/plc-ops.jsonl" >>"$RUN_DIR/plcstub.log" 2>&1 &
	echo $! >"$RUN_DIR/plc.pid"
	wait_http "http://127.0.0.1:$PLC_PORT/_health"
}

stop_one() {
	local pidf=$1
	if alive "$pidf"; then
		local pid
		pid=$(cat "$pidf")
		kill "$pid"
		for _ in $(seq 1 150); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
		kill -0 "$pid" 2>/dev/null && kill -9 "$pid"
	fi
	rm -f "$pidf"
}

# Both servers keep their state in the same place, so stop whichever runs.
stop() {
	stop_one "$RUN_DIR/cocoon.pid"
	stop_one "$RUN_DIR/ref.pid"
	stop_one "$RUN_DIR/plc.pid"
}

status() {
	for p in cocoon ref plc; do
		if alive "$RUN_DIR/$p.pid"; then echo "$p: pid $(cat "$RUN_DIR/$p.pid")"; else echo "$p: stopped"; fi
	done
	curl -s "http://127.0.0.1:$PORT/xrpc/_health" && echo
}

save() {
	[[ -n ${1:-} ]] || { echo "usage: $0 save NAME" >&2; exit 2; }
	stop
	rm -rf "${SNAPS:?}/$1"
	cp -a "$STATE" "$SNAPS/$1"
	du -sh "$SNAPS/$1"
}

restore() {
	[[ -n ${1:-} && -d $SNAPS/$1 ]] || { echo "no snapshot ${1:-} in $SNAPS" >&2; exit 2; }
	stop
	rm -rf "$STATE"
	# "/.": a snapshot that is a link has to be copied, not linked and changed.
	cp -a "$SNAPS/$1/." "$STATE"
	# Write the copy out now, not during the run that is about to be measured.
	sync -f "$STATE"
	echo "restored $1"
}

reset() {
	stop
	rm -rf "$STATE"
}
