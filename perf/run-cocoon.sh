#!/usr/bin/env bash
# Run cocoon fully locally for perf work: sqlite, blobs in the database (no
# S3), no relays, and a stub PLC directory. See perf/README.md.
#
#   perf/run-cocoon.sh build              build cocoon, plcstub, seed and loadgen
#   perf/run-cocoon.sh start              start plcstub + cocoon (fresh state if none)
#   perf/run-cocoon.sh stop               stop both
#   perf/run-cocoon.sh status             show pids and health
#   perf/run-cocoon.sh save NAME          snapshot state (stops cocoon first)
#   perf/run-cocoon.sh restore NAME       replace state with a snapshot (stops first)
#   perf/run-cocoon.sh reset              delete state, including keys (keeps snapshots)
#
# Environment:
#   PERF_DIR   state, snapshots and binaries (default /tmp/cocoon-perf, which is
#              tmpfs on penguin: no real fsync cost; use /data/cocoon-perf for
#              an NVMe-backed sqlite like production's)
#   RUN_DIR    pidfiles and logs (default /tmp/cocoon-perf, whatever PERF_DIR is)
#   PORT       cocoon port (default 2583); PLC_PORT (2582); METRICS_PORT (2584)
#   CPUS       optional taskset CPU list for cocoon, e.g. 0-3
#   LOAD_CPUS  optional taskset CPU list for plcstub (ab.sh uses it for loadgen)
#   COCOON_BIN cocoon binary to run (default $PERF_DIR/bin/cocoon)
#   COCOON_ENV extra environment for cocoon, e.g. "GOGC=200 GODEBUG=gctrace=1"
#   GOMAXPROCS passed through to cocoon if set
#   LOG_LEVEL  cocoon log level (default info, as in production)
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
PERF_DIR=${PERF_DIR:-/tmp/cocoon-perf}
RUN_DIR=${RUN_DIR:-/tmp/cocoon-perf}
PORT=${PORT:-2583}
PLC_PORT=${PLC_PORT:-2582}
METRICS_PORT=${METRICS_PORT:-2584}
LOG_LEVEL=${LOG_LEVEL:-info}
BIN=$PERF_DIR/bin
COCOON_BIN=${COCOON_BIN:-$BIN/cocoon}
STATE=$PERF_DIR/state
SNAPS=$PERF_DIR/snapshots
HOSTNAME_=localhost:$PORT

mkdir -p "$BIN" "$STATE" "$SNAPS" "$RUN_DIR"

build() {
	cd "$REPO"
	# Keep symbols and DWARF so microscope can name frames.
	CGO_ENABLED=1 go build -o "$BIN/cocoon" ./cmd/cocoon
	go build -o "$BIN/plcstub" ./perf/plcstub
	go build -o "$BIN/seed" ./perf/seed
	go build -o "$BIN/loadgen" ./perf/loadgen
	go build -o "$BIN/abstat" ./perf/abstat
	echo "built into $BIN"
}

alive() { [[ -f $1 ]] && kill -0 "$(cat "$1")" 2>/dev/null; }

wait_http() {
	local url=$1
	for _ in $(seq 1 200); do
		curl -sf "$url" >/dev/null 2>&1 && return 0
		sleep 0.1
	done
	echo "timed out waiting for $url" >&2
	return 1
}

start() {
	[[ -x $COCOON_BIN ]] || build
	mkdir -p "$STATE/data" "$STATE/keys"
	[[ -f $STATE/keys/rotation.key ]] || "$COCOON_BIN" create-rotation-key --out "$STATE/keys/rotation.key" >/dev/null
	[[ -f $STATE/keys/jwk.key ]] || "$COCOON_BIN" create-private-jwk --out "$STATE/keys/jwk.key" >/dev/null
	[[ -f $STATE/session.secret ]] || head -c 32 /dev/urandom | base64 | tr -d '\n=' >"$STATE/session.secret"

	if ! alive "$RUN_DIR/plc.pid"; then
		${LOAD_CPUS:+taskset -c $LOAD_CPUS} "$BIN/plcstub" -addr "127.0.0.1:$PLC_PORT" -log "$STATE/plc-ops.jsonl" >>"$RUN_DIR/plcstub.log" 2>&1 &
		echo $! >"$RUN_DIR/plc.pid"
		wait_http "http://127.0.0.1:$PLC_PORT/_health"
	fi

	if alive "$RUN_DIR/cocoon.pid"; then
		echo "cocoon already running (pid $(cat "$RUN_DIR/cocoon.pid"))"
		return
	fi

	local pin=()
	[[ -n ${CPUS:-} ]] && pin=(taskset -c "$CPUS")
	# cocoon loads ./server/templates and reads ./nonce.secret from its
	# working directory, so run it from the state dir with templates linked.
	mkdir -p "$STATE/server"
	ln -sfn "$REPO/server/templates" "$STATE/server/templates"
	(
		cd "$STATE"
		env -i PATH="$PATH" HOME="$HOME" ${GOMAXPROCS:+GOMAXPROCS=$GOMAXPROCS} \
			COCOON_ADDR="127.0.0.1:$PORT" \
			COCOON_DB_TYPE=sqlite \
			COCOON_DB_NAME="$STATE/data/cocoon.db" \
			COCOON_HOSTNAME="$HOSTNAME_" \
			COCOON_DID="did:web:localhost%3A$PORT" \
			COCOON_HANDLE_DOMAINS=".perf.test" \
			COCOON_ROTATION_KEY_PATH="$STATE/keys/rotation.key" \
			COCOON_JWK_PATH="$STATE/keys/jwk.key" \
			COCOON_CONTACT_EMAIL="perf@perf.test" \
			COCOON_ADMIN_PASSWORD="perf-admin" \
			COCOON_REQUIRE_INVITE=false \
			COCOON_SESSION_SECRET="$(cat "$STATE/session.secret")" \
			COCOON_PLC_URL="http://127.0.0.1:$PLC_PORT" \
			COCOON_LOG_LEVEL="$LOG_LEVEL" \
			METRICS_LISTEN_ADDRESS="127.0.0.1:$METRICS_PORT" \
			${COCOON_ENV:-} \
			"${pin[@]}" "$COCOON_BIN" run >>"$RUN_DIR/cocoon.log" 2>&1 &
		echo $! >"$RUN_DIR/cocoon.pid"
	)
	wait_http "http://127.0.0.1:$PORT/xrpc/_health"
	echo "cocoon pid $(cat "$RUN_DIR/cocoon.pid") on http://127.0.0.1:$PORT (pidfile $RUN_DIR/cocoon.pid, log $RUN_DIR/cocoon.log)"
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

stop() {
	stop_one "$RUN_DIR/cocoon.pid"
	stop_one "$RUN_DIR/plc.pid"
}

status() {
	for p in cocoon plc; do
		if alive "$RUN_DIR/$p.pid"; then echo "$p: pid $(cat "$RUN_DIR/$p.pid")"; else echo "$p: stopped"; fi
	done
	curl -s "http://127.0.0.1:$PORT/xrpc/_health" && echo
}

case ${1:-} in
build) build ;;
start) start ;;
stop) stop ;;
status) status ;;
save)
	[[ -n ${2:-} ]] || { echo "usage: $0 save NAME" >&2; exit 2; }
	stop
	rm -rf "${SNAPS:?}/$2"
	cp -a "$STATE" "$SNAPS/$2"
	du -sh "$SNAPS/$2"
	;;
restore)
	[[ -d $SNAPS/${2:-} && -n ${2:-} ]] || { echo "no snapshot ${2:-} in $SNAPS" >&2; exit 2; }
	stop
	rm -rf "$STATE"
	cp -a "$SNAPS/$2" "$STATE"
	# Write the copy out now, not during the run that is about to be measured.
	sync -f "$STATE"
	echo "restored $2"
	;;
reset)
	stop
	rm -rf "$STATE"
	;;
*)
	sed -n '2,27p' "$0"
	exit 2
	;;
esac
