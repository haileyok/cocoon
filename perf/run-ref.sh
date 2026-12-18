#!/usr/bin/env bash
# Run the reference PDS (bluesky-social/atproto) for perf work, beside
# run-cocoon.sh and with the same commands, state directory, snapshots, stub
# PLC directory and ports. See perf/README.md.
#
#   perf/net.sh perf/run-ref.sh start     start plcstub + the reference (fresh state if none)
#   perf/net.sh perf/run-ref.sh stop      stop both
#   perf/run-ref.sh status | save NAME | restore NAME | reset    as in run-cocoon.sh
#
# It starts only under perf/net.sh, where there is no way out: the reference
# looks up handles and fetches documents, and this is not the place to find out
# what else it calls.
#
# It runs as its own image does (NODE_ENV=production, plain node, UV_USE_IO_URING=0),
# with data and blobs on disk, rate limits off and logs at info, as cocoon has
# them here. Telemetry is left out: it costs CPU and has nowhere to send. Its
# hostname is not localhost, which would need dev mode, where it also checks every
# answer against its schema. Its event stream goes back 72 hours, as far as cocoon
# keeps events, and not its default of 24.
#
# Environment: PERF_DIR, RUN_DIR, PORT, PLC_PORT, CPUS, LOAD_CPUS, LOG_DIR, LOG_LEVEL and
# MEM_LIMIT as in run-cocoon.sh, and
#   REF_DIR    checkout of atproto, built by conformance/pair/build-ref.sh
#              (default ~/cocoon-perf/conformance/atproto)
#   REF_ENV    extra environment, e.g. "PDS_BSKY_APP_VIEW_URL=https://appview.zz ..."
#   REF_NODE   extra arguments for node
#   NODE_DIR   directory of the node binary (net.sh finds it)
set -euo pipefail

. "$(dirname "$0")/lib.sh"
LOG_LEVEL=${LOG_LEVEL:-info} LOG_DIR=${LOG_DIR:-$RUN_DIR}
REF_DIR=${REF_DIR:-$HOME/cocoon-perf/conformance/atproto}
NODE_DIR=${NODE_DIR:-$(dirname "$(readlink -f "$(command -v node)")")}

start() {
	if [[ -n $(ip route 2>/dev/null) ]]; then
		echo "run-ref.sh: there is a way out to the network here. Use perf/net.sh perf/run-ref.sh start" >&2
		exit 1
	fi
	mkdir -p "$STATE/data" "$STATE/blobs" "$STATE/blobs-tmp" "$STATE/keys"
	[[ -f $STATE/keys/rotation.hex ]] || od -An -tx1 -N32 /dev/urandom | tr -d ' \n' >"$STATE/keys/rotation.hex"
	[[ -f $STATE/session.secret ]] || head -c 32 /dev/urandom | base64 | tr -d '\n=' >"$STATE/session.secret"
	start_plc

	if alive "$RUN_DIR/ref.pid"; then
		echo "the reference is already running (pid $(cat "$RUN_DIR/ref.pid"))"
		return
	fi
	local pin=()
	[[ -n ${CPUS:-} ]] && pin=(taskset -c "$CPUS")
	(
		cd "$REF_DIR/services/pds"
		limit_memory
		env -i PATH="$NODE_DIR:/usr/bin:/bin" HOME="$HOME" NODE_ENV=production UV_USE_IO_URING=0 \
			LOG_ENABLED=true LOG_LEVEL="$LOG_LEVEL" \
			PDS_PORT="$PORT" PDS_HOSTNAME=pds.perf.test \
			PDS_SERVICE_HANDLE_DOMAINS=.perf.test PDS_ADMIN_PASSWORD=perf-admin \
			PDS_JWT_SECRET="$(cat "$STATE/session.secret")" PDS_DPOP_SECRET="$(printf '%064d' 7)" \
			PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX="$(cat "$STATE/keys/rotation.hex")" \
			PDS_DATA_DIRECTORY="$STATE/data" \
			PDS_BLOBSTORE_DISK_LOCATION="$STATE/blobs" PDS_BLOBSTORE_DISK_TMP_LOCATION="$STATE/blobs-tmp" \
			PDS_DID_PLC_URL="http://plc.zz:$PLC_PORT" PDS_DISABLE_SSRF_PROTECTION=true \
			PDS_CONTACT_EMAIL_ADDRESS=perf@perf.test PDS_INVITE_REQUIRED=false \
			PDS_RATE_LIMITS_ENABLED=false PDS_REPO_BACKFILL_LIMIT_MS=259200000 \
			${REF_ENV:-} \
			"${pin[@]}" node --enable-source-maps ${REF_NODE:-} index.ts >>"$LOG_DIR/ref.log" 2>&1 &
		echo $! >"$RUN_DIR/ref.pid"
	)
	wait_http "http://127.0.0.1:$PORT/xrpc/_health"
	echo "reference pid $(cat "$RUN_DIR/ref.pid") on http://127.0.0.1:$PORT (pidfile $RUN_DIR/ref.pid, log $LOG_DIR/ref.log)"
}

case ${1:-} in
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
