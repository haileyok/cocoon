#!/usr/bin/env bash
# Run the reference PDS and cocoon side by side, in one container that has no
# way out to the internet. See README.md.
#
#   pair.sh build             build the reference (first time only), cocoon and confnet
#   pair.sh start             start the pair from empty state (builds what is missing)
#   pair.sh stop              stop it and keep its logs
#   pair.sh restart           stop + start: fresh, empty state
#   pair.sh restart-b         rebuild cocoon and restart only it, keeping its data
#   pair.sh check             prove both servers can resolve DIDs and fetch URLs
#   pair.sh status            ports and health
#   pair.sh env               print the settings as shell variables
#   pair.sh logs a|b|plc|net  follow a log
#
# Environment:
#   CONF_NAME   name of this pair (default: your user name). Use your own.
#   CONF_PORT   first of four ports on 127.0.0.1 (default 27100):
#               +0 server A, +1 server B, +2 PLC directory, +3 confnet control
#   CONF_HOME   builds and state (default ~/cocoon-perf/conformance)
#   COCOON_SRC  cocoon worktree to build (default: the one this script is in)
#   A, B        what runs in each slot: ref or cocoon (default A=ref B=cocoon)
#   COCOON_BIN  use this cocoon binary instead of building one
#   CONF_ZONE   domain everything lives in (default zz). Not test: the reference
#               refuses to fetch from .test names, and both refuse OAuth clients there
#   REF_RATE_LIMITS=true turns the reference's rate limits on (default false)
#   COCOON_ENV  extra NAME=value words for cocoon's environment
#   REF_ENV     extra NAME=value words for the reference's environment
#   S3STUB      a program that acts as S3 on the address after -addr: both servers
#               keep their blobs there then, each in a bucket of its own
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
CONF_NAME=${CONF_NAME:-$(id -un)}
CONF_PORT=${CONF_PORT:-27100}
CONF_HOME=${CONF_HOME:-$HOME/cocoon-perf/conformance}
COCOON_SRC=${COCOON_SRC:-$(cd "$here/.." && pwd)}
CPUS=${CPUS:-0-11,24-35}
A=${A:-ref}
B=${B:-cocoon}
REF_RATE_LIMITS=${REF_RATE_LIMITS:-false}
C=cocoon-conf-$CONF_NAME
S3=127.0.0.1:3191 # in the container
STATE=$CONF_HOME/state/$CONF_NAME
CONF_ZONE=${CONF_ZONE:-zz}
REF=$CONF_HOME/atproto
ADMIN_PASSWORD=conf-admin
PA=$CONF_PORT PB=$((CONF_PORT + 1)) PPLC=$((CONF_PORT + 2)) PCTL=$((CONF_PORT + 3))
# cocoon links the host's glibc, so the image is the host's own distribution.
# shellcheck disable=SC1091
IMAGE=${CONF_IMAGE:-$(. /etc/os-release && echo "$ID:$VERSION_ID")}

die() { echo "pair.sh: $*" >&2; exit 1; }
# The zone of the pair that is running, whatever the environment says now. Pairs
# started before zones existed are on .test.
running_zone() { cat "$STATE/zone" 2>/dev/null || echo test; }
# Likewise what runs in slot a or b. Pairs started before this was recorded
# are whatever the environment says.
running_kind() { cat "$STATE/kind-$1" 2>/dev/null || echo "$2"; }
running() { [[ $(docker inspect -f '{{.State.Running}}' "$C" 2>/dev/null) == true ]]; }

build_ref() { [[ -f $CONF_HOME/ref.built ]] || "$here/pair/build-ref.sh"; cp "$here/pair/plc.mjs" "$REF/packages/dev-env/conformance-plc.mjs"; }
build_cocoon() {
	mkdir -p "$STATE/bin"
	if [[ -n ${COCOON_BIN:-} ]]; then
		cp "$COCOON_BIN" "$STATE/bin/cocoon.new"
	else
		# An unmodified production build, except for the version string: "dev"
		# would turn off Secure cookies.
		(cd "$COCOON_SRC" && CGO_ENABLED=1 CGO_CFLAGS="-g -O2 -DHAVE_FDATASYNC=1" taskset -c "$CPUS" go build -ldflags "-X main.Version=conformance" -o "$STATE/bin/cocoon.new" ./cmd/cocoon)
	fi
	mv "$STATE/bin/cocoon.new" "$STATE/bin/cocoon"
}
build_net() { mkdir -p "$STATE/bin" && (cd "$here" && CGO_ENABLED=0 taskset -c "$CPUS" go build -o "$STATE/bin/confnet" ./cmd/confnet); }
build() { build_ref; build_cocoon; build_net; [[ -z ${S3STUB:-} ]] || cp "$S3STUB" "$STATE/bin/s3stub"; }

spawn() { # name, dir, command...: run in the container with a log file
	local name=$1 dir=$2
	shift 2
	docker exec -d -w "$dir" "$C" sh -c 'echo $$ >/state/run/'"$name"'.pid; exec taskset -c '"$CPUS"' "$@" >>/state/logs/'"$name"'.log 2>&1' sh "$@"
}

wait_for() { # url
	for _ in $(seq 1 300); do
		curl -sf -o /dev/null "$1" && return
		sleep 0.1
	done
	die "timed out waiting for $1; logs are in $STATE/logs"
}

start_ref() { # slot, hostname, port
	local d=$STATE/$1 s3=
	[[ -z ${S3STUB:-} ]] || s3="PDS_BLOBSTORE_DISK_LOCATION= PDS_BLOBSTORE_S3_BUCKET=$1 PDS_BLOBSTORE_S3_REGION=us-east-1 PDS_BLOBSTORE_S3_ENDPOINT=http://$S3 PDS_BLOBSTORE_S3_FORCE_PATH_STYLE=true PDS_BLOBSTORE_S3_ACCESS_KEY_ID=x PDS_BLOBSTORE_S3_SECRET_ACCESS_KEY=y"
	mkdir -p "$d/data" "$d/blobs"
	[[ -f $d/rotation.hex ]] || od -An -tx1 -N32 /dev/urandom | tr -d ' \n' >"$d/rotation.hex"
	# shellcheck disable=SC2086
	spawn "$1" /ref/services/pds env -i PATH="$NODE_DIR" NODE_ENV=production NODE_EXTRA_CA_CERTS=/state/ca.pem \
		LOG_ENABLED=true LOG_LEVEL=info \
		PDS_PORT="$3" PDS_HOSTNAME="$2" PDS_ADMIN_PASSWORD="$ADMIN_PASSWORD" \
		PDS_JWT_SECRET=conformance-jwt-secret-0123456789abcdef PDS_DPOP_SECRET="$(printf '%064d' 7)" \
		PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX="$(cat "$d/rotation.hex")" \
		PDS_DATA_DIRECTORY="/state/$1/data" PDS_BLOBSTORE_DISK_LOCATION="/state/$1/blobs" PDS_BLOB_UPLOAD_LIMIT=5242880 \
		PDS_DID_PLC_URL=https://plc.$CONF_ZONE PDS_CONTACT_EMAIL_ADDRESS=contact@conf.$CONF_ZONE PDS_INVITE_REQUIRED=false \
		PDS_BSKY_APP_VIEW_URL=https://appview.$CONF_ZONE PDS_BSKY_APP_VIEW_DID=did:web:appview.$CONF_ZONE \
		PDS_MOD_SERVICE_URL=https://mod.$CONF_ZONE PDS_MOD_SERVICE_DID=did:web:mod.$CONF_ZONE \
		PDS_EMAIL_SMTP_URL=smtp://127.0.0.1:1025 PDS_EMAIL_FROM_ADDRESS=noreply@conf.$CONF_ZONE \
		PDS_RATE_LIMITS_ENABLED="$REF_RATE_LIMITS" $s3 ${REF_ENV:-} \
		node --enable-source-maps index.ts
}

start_cocoon() { # slot, hostname, port
	local d=$STATE/$1 s3=
	[[ -z ${S3STUB:-} ]] || s3="COCOON_S3_BLOBSTORE_ENABLED=true COCOON_S3_BUCKET=$1 COCOON_S3_REGION=us-east-1 COCOON_S3_ENDPOINT=http://$S3 COCOON_S3_ACCESS_KEY=x COCOON_S3_SECRET_KEY=y"
	mkdir -p "$d/data"
	[[ -f $d/rotation.key ]] || "$STATE/bin/cocoon" create-rotation-key --out "$d/rotation.key" >/dev/null
	[[ -f $d/jwk.key ]] || "$STATE/bin/cocoon" create-private-jwk --out "$d/jwk.key" >/dev/null
	# shellcheck disable=SC2086
	spawn "$1" "/state/$1" env -i PATH=/bin SSL_CERT_FILE=/state/ca.pem \
		COCOON_ADDR=":$3" COCOON_HOSTNAME="$2" COCOON_DID="did:web:$2" COCOON_ADMIN_PASSWORD="$ADMIN_PASSWORD" \
		COCOON_DB_TYPE=sqlite COCOON_DB_NAME="/state/$1/data/cocoon.db" \
		COCOON_ROTATION_KEY_PATH="/state/$1/rotation.key" COCOON_JWK_PATH="/state/$1/jwk.key" \
		COCOON_SESSION_SECRET=conformance-session-secret-0123456789 COCOON_BLOB_UPLOAD_LIMIT=5242880 \
		COCOON_PLC_URL=https://plc.$CONF_ZONE COCOON_CONTACT_EMAIL=contact@conf.$CONF_ZONE COCOON_REQUIRE_INVITE=false \
		COCOON_FALLBACK_PROXY=did:web:appview.$CONF_ZONE#bsky_appview \
		COCOON_MOD_PROXY=did:web:mod.$CONF_ZONE#atproto_labeler \
		COCOON_SMTP_HOST=127.0.0.1 COCOON_SMTP_PORT=1025 COCOON_SMTP_USER=conf COCOON_SMTP_PASS=conf \
		COCOON_SMTP_EMAIL=noreply@conf.$CONF_ZONE COCOON_SMTP_NAME=conf \
		COCOON_LOG_LEVEL=info $s3 ${COCOON_ENV:-} \
		/state/bin/cocoon run
}

start_slot() { # slot, kind
	local host=$1.$CONF_ZONE port=3000
	[[ $1 == b ]] && port=3001
	case $2 in
	ref) start_ref "$1" "$host" "$port" ;;
	cocoon) start_cocoon "$1" "$host" "$port" ;;
	*) die "slot $1: unknown kind '$2' (want ref or cocoon)" ;;
	esac
}

start() {
	running && die "$C is already running (pair.sh stop, or restart for fresh state)"
	build
	rm -rf "${STATE:?}/a" "${STATE:?}/b" "${STATE:?}/logs" "${STATE:?}/run"
	mkdir -p "$STATE"/{a,b,logs,run}
	echo "$CONF_ZONE" >"$STATE/zone"
	docker rm -f "$C" >/dev/null 2>&1 || true
	# node comes from the nix store on this machine.
	local opts=()
	[[ -d /nix/store ]] && opts+=(-v /nix/store:/nix/store:ro)
	# Files in $STATE should be ours. Under rootless docker the container's root
	# already is us.
	[[ $(docker info -f '{{.SecurityOptions}}') == *rootless* ]] || opts+=(--user "$(id -u):$(id -g)")
	docker run -d --init --name "$C" --dns 127.0.0.1 --dns-search . "${opts[@]}" \
		-p "127.0.0.1:$PA:3000" -p "127.0.0.1:$PB:3001" -p "127.0.0.1:$PPLC:2582" -p "127.0.0.1:$PCTL:9000" \
		-v "$REF:/ref:ro" -v "$STATE:/state" "$IMAGE" sleep 2147483647 >/dev/null
	# Give confnet its public-looking address, and take away the way out.
	docker run --rm --network "container:$C" --cap-add NET_ADMIN busybox:1.37 \
		sh -c 'ip addr add 1.2.3.4/32 dev lo && ip addr add 1.2.3.5/32 dev lo && ip route del default'
	spawn net /state /state/bin/confnet -ca /state/ca.pem -zone "$CONF_ZONE" \
		-backends "a.$CONF_ZONE=http://127.0.0.1:3000,b.$CONF_ZONE=http://127.0.0.1:3001,plc.$CONF_ZONE=http://127.0.0.1:2582"
	wait_for "http://127.0.0.1:$PCTL/health"
	spawn plc /ref/packages/dev-env env -i PATH="$NODE_DIR" NODE_ENV=production PLC_PORT=2582 node conformance-plc.mjs
	wait_for "http://127.0.0.1:$PPLC/_health"
	[[ -z ${S3STUB:-} ]] || spawn s3 /state /state/bin/s3stub -addr "$S3"
	echo "$A" >"$STATE/kind-a"
	echo "$B" >"$STATE/kind-b"
	start_slot a "$A"
	start_slot b "$B"
	wait_for "http://127.0.0.1:$PA/xrpc/_health"
	wait_for "http://127.0.0.1:$PB/xrpc/_health"
	status
}

stop() { docker rm -f "$C" >/dev/null 2>&1 || true; }

restart_b() {
	running || die "$C is not running"
	CONF_ZONE=$(running_zone)
	B=$(running_kind b "$B")
	[[ $B == cocoon ]] && build_cocoon
	docker exec "$C" sh -c 'p=$(cat /state/run/b.pid); kill $p; while kill -0 $p 2>/dev/null; do sleep 0.1; done'
	start_slot b "$B"
	wait_for "http://127.0.0.1:$PB/xrpc/_health"
	status
}

check() {
	running || die "$C is not running"
	# shellcheck disable=SC2046
	(cd "$here" && env $(print_env) go run ./cmd/check)
}

print_env() {
	cat <<-END
		CONF_A=http://127.0.0.1:$PA
		CONF_B=http://127.0.0.1:$PB
		CONF_A_KIND=$(running_kind a "$A")
		CONF_B_KIND=$(running_kind b "$B")
		CONF_ZONE=$(running_zone)
		CONF_PLC=http://127.0.0.1:$PPLC
		CONF_CONTROL=http://127.0.0.1:$PCTL
		CONF_ADMIN_PASSWORD=$ADMIN_PASSWORD
		CONF_LOGS=$STATE/logs
	END
}

status() {
	running || { echo "$C: stopped"; return 1; }
	print_env
	echo "A ($(running_kind a "$A"), a.$(running_zone)): $(curl -s "http://127.0.0.1:$PA/xrpc/_health")"
	echo "B ($(running_kind b "$B"), b.$(running_zone)): $(curl -s "http://127.0.0.1:$PB/xrpc/_health")"
}

NODE_DIR=$(dirname "$(readlink -f "$(command -v node)")")

case ${1:-} in
build) build ;;
start) start ;;
stop) stop ;;
restart) stop; start ;;
restart-b) restart_b ;;
status) status ;;
check) check ;;
env) print_env ;;
logs) tail -n 50 -f "$STATE/logs/${2:?a, b, plc or net}.log" ;;
*) sed -n '2,31p' "$0"; exit 2 ;;
esac
