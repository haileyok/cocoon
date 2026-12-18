#!/usr/bin/env bash
# Run ab.sh with an AppView and an S3 for both servers: what the pt: workloads
# of loadgen need. Takes ab.sh's arguments. Run it under net.sh:
#
#   perf/net.sh perf/pt.sh TAG 3 "pt:timeline pt:app" ref=ref@ref new=/path/cocoon@base
#
# cocoon keeps its blobs in SQLite and the reference on disk. With S3=1 both keep
# them in perf/s3stub.
#
# Environment: everything ab.sh takes, and
#   S3         1 to keep blobs in the S3 stub
#   S3_DELAY   how long it takes to answer (default 0s)
#   STUB_PORT  port of the AppView stub's control (default 2590); S3 is at +1
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
export PERF_DIR=${PERF_DIR:-/tmp/cocoon-perf} RUN_DIR=${RUN_DIR:-/tmp/cocoon-perf}
STUB_PORT=${STUB_PORT:-2590}
S3_AT=127.0.0.1:$((STUB_PORT + 1))
mkdir -p "$RUN_DIR" "$PERF_DIR/tmp"
pin=()
[[ -n ${LOAD_CPUS:-} ]] && pin=(taskset -c "$LOAD_CPUS")

"${pin[@]}" "$PERF_DIR/bin/appviewstub" -ca "$RUN_DIR/ca.pem" -control "127.0.0.1:$STUB_PORT" >"$RUN_DIR/appviewstub.log" 2>&1 &
stubs=($!)
"${pin[@]}" "$PERF_DIR/bin/s3stub" -addr "$S3_AT" -delay "${S3_DELAY:-0s}" >"$RUN_DIR/s3stub.log" 2>&1 &
stubs+=($!)
trap 'kill "${stubs[@]}" 2>/dev/null || true' EXIT
for url in "http://127.0.0.1:$STUB_PORT/health" "http://$S3_AT/_health"; do
	for _ in $(seq 1 100); do curl -sf "$url" >/dev/null && break; sleep 0.1; done
	curl -sf "$url" >/dev/null || { echo "pt.sh: no stub at $url; see $RUN_DIR" >&2; exit 1; }
done

common_cocoon="SSL_CERT_FILE=$RUN_DIR/ca.pem TMPDIR=$PERF_DIR/tmp COCOON_FALLBACK_PROXY=did:web:appview.zz#bsky_appview"
common_ref="NODE_EXTRA_CA_CERTS=$RUN_DIR/ca.pem PDS_BSKY_APP_VIEW_URL=https://appview.zz PDS_BSKY_APP_VIEW_DID=did:web:appview.zz PDS_BLOB_UPLOAD_LIMIT=314572800"
if [[ ${S3:-} == 1 ]]; then
	common_cocoon+=" COCOON_S3_BLOBSTORE_ENABLED=true COCOON_S3_REGION=us-east-1 COCOON_S3_BUCKET=blobs COCOON_S3_ENDPOINT=http://$S3_AT COCOON_S3_ACCESS_KEY=x COCOON_S3_SECRET_KEY=y"
	common_ref+=" PDS_BLOBSTORE_DISK_LOCATION= PDS_BLOBSTORE_DISK_TMP_LOCATION= PDS_BLOBSTORE_S3_BUCKET=blobs PDS_BLOBSTORE_S3_REGION=us-east-1 PDS_BLOBSTORE_S3_ENDPOINT=http://$S3_AT PDS_BLOBSTORE_S3_FORCE_PATH_STYLE=true PDS_BLOBSTORE_S3_ACCESS_KEY_ID=x PDS_BLOBSTORE_S3_SECRET_ACCESS_KEY=y"
fi
# A build's own ENV_<LABEL> replaces COCOON_ENV in ab.sh, so it needs these too.
for v in $(compgen -v ENV_ || true); do
	if [[ " $* " == *" ${v#ENV_}=ref"* ]]; then
		export "$v=$common_ref ${!v}"
	else
		export "$v=$common_cocoon ${!v}"
	fi
done
export COCOON_ENV="$common_cocoon ${COCOON_ENV:-}" REF_ENV="$common_ref ${REF_ENV:-}"
LOADGEN_FLAGS="-stub http://127.0.0.1:$STUB_PORT ${LOADGEN_FLAGS:-}" "$HERE/${BY:-ab.sh}" "$@"
