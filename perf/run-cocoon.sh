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
#   LOG_DIR    where the server's log goes instead (default RUN_DIR). On the disk that holds the data
#              a request can wait in writing its log for what others write there
#   LOG_LEVEL  cocoon log level (default info, as in production)
#   MEM_LIMIT  most memory for the server, with its page cache, e.g. 12G (only
#              under perf/net.sh)
set -euo pipefail

. "$(dirname "$0")/lib.sh"
METRICS_PORT=${METRICS_PORT:-2584}
LOG_LEVEL=${LOG_LEVEL:-info} LOG_DIR=${LOG_DIR:-$RUN_DIR}
COCOON_BIN=${COCOON_BIN:-$BIN/cocoon}
HOSTNAME_=localhost:$PORT

build() {
	cd "$REPO"
	# Keep symbols and DWARF so microscope can name frames.
	CGO_ENABLED=1 CGO_CFLAGS="-g -O2 -DHAVE_FDATASYNC=1" go build -o "$BIN/cocoon" ./cmd/cocoon
	go build -o "$BIN/plcstub" ./perf/plcstub
	go build -o "$BIN/seed" ./perf/seed
	go build -o "$BIN/loadgen" ./perf/loadgen
	go build -o "$BIN/abstat" ./perf/abstat
	go build -o "$BIN/snapsync" ./perf/snapsync
	echo "built into $BIN"
}

start() {
	[[ -x $COCOON_BIN ]] || build
	mkdir -p "$STATE/data" "$STATE/keys"
	[[ -f $STATE/keys/rotation.key ]] || "$COCOON_BIN" create-rotation-key --out "$STATE/keys/rotation.key" >/dev/null
	[[ -f $STATE/keys/jwk.key ]] || "$COCOON_BIN" create-private-jwk --out "$STATE/keys/jwk.key" >/dev/null
	[[ -f $STATE/session.secret ]] || head -c 32 /dev/urandom | base64 | tr -d '\n=' >"$STATE/session.secret"

	start_plc

	if alive "$RUN_DIR/cocoon.pid"; then
		echo "cocoon already running (pid $(cat "$RUN_DIR/cocoon.pid"))"
		return
	fi

	local pin=()
	[[ -n ${CPUS:-} ]] && pin=(taskset -c "$CPUS")
	# cocoon loads ./server/templates from its working directory, so run it from
	# the state dir with templates linked.
	mkdir -p "$STATE/server"
	ln -sfn "$REPO/server/templates" "$STATE/server/templates"
	(
		cd "$STATE"
		limit_memory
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
			"${pin[@]}" "$COCOON_BIN" run >>"$LOG_DIR/cocoon.log" 2>&1 &
		echo $! >"$RUN_DIR/cocoon.pid"
	)
	wait_http "http://127.0.0.1:$PORT/xrpc/_health"
	echo "cocoon pid $(cat "$RUN_DIR/cocoon.pid") on http://127.0.0.1:$PORT (pidfile $RUN_DIR/cocoon.pid, log $LOG_DIR/cocoon.log)"
}

case ${1:-} in
build) build ;;
start) start ;;
stop) stop ;;
status) status ;;
save) save "${2:-}" ;;
restore) restore "${2:-}" ;;
reset) reset ;;
*)
	sed -n '2,29p' "$0"
	exit 2
	;;
esac
