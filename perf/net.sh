#!/usr/bin/env bash
# Run a command where nothing but its own loopback can be reached, so that a
# server under test can't talk to the internet whatever its settings say.
#
#   perf/net.sh perf/run-ref.sh start
#   perf/net.sh perf/ab.sh TAG 3 "creates" ref=ref@ref new=/path/cocoon@base
#   perf/net.sh stop                      remove the container
#
# It is one container, started on first use and shared by all commands of one
# NET_NAME. They have this machine's programs, your user, and the same paths:
# ~/cocoon-perf is writable, ~/worktrees and /nix/store are not.
# Servers, stubs and the load generator all have to run in it to see each other.
# It starts no seccomp filter, which would cost every system call a little.
#
# 1.2.3.4 and 1.2.3.5 are on its loopback too, for what a server refuses to
# fetch from a private address. appview.zz and s3.zz are names for 1.2.3.4, plc.zz
# is one for 127.0.0.1: the reference refuses to fetch from an IP address.
#
# Environment:
#   NET_NAME   name of the container, after cocoon-net- (default: this
#              worktree's directory name)
#   NET_MOUNTS more docker -v arguments, space separated, when it is started
# The variables that run-cocoon.sh, run-ref.sh and ab.sh take are passed on.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
C=cocoon-net-${NET_NAME:-$(basename "$(dirname "$here")")}
[[ $# -gt 0 ]] || { sed -n '2,25p' "$0"; exit 2; }

if [[ $1 == stop ]]; then
	docker rm -f "$C" >/dev/null 2>&1 || true
	exit
fi

start() {
	# The container has the host's own programs, so its image is the host's
	# distribution: libraries that they load from outside /usr match.
	local image opts=()
	# shellcheck disable=SC1091
	image=$(. /etc/os-release && echo "$ID:$VERSION_ID")
	[[ -d /nix/store ]] && opts+=(-v /nix/store:/nix/store:ro)
	for m in ${NET_MOUNTS:-}; do opts+=(-v "$m"); done
	# Files it writes should be ours. Under rootless docker its root is us.
	[[ $(docker info -f '{{.SecurityOptions}}') == *rootless* ]] || opts+=(--user "$(id -u):$(id -g)")
	# For MEM_LIMIT: where this user may make control groups.
	local cg=/sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service
	[[ -w $cg ]] && opts+=(--cgroupns host -v "$cg:/cgroup")
	mkdir -p "$HOME/cocoon-perf/net-tmp"
	docker run -d --init --name "$C" --network none --pid host --security-opt seccomp=unconfined \
		--ulimit nofile=200000:200000 --pids-limit -1 \
		--add-host appview.zz:1.2.3.4 --add-host s3.zz:1.2.3.4 --add-host plc.zz:127.0.0.1 \
		-v /usr:/usr:ro -v "$HOME/worktrees:$HOME/worktrees:ro" \
		-v "$HOME/cocoon-perf:$HOME/cocoon-perf" -v "$HOME/cocoon-perf/net-tmp:/var/tmp" \
		"${opts[@]}" "$image" sleep 2147483647 >/dev/null
	docker run --rm --network "container:$C" --cap-add NET_ADMIN busybox:1.37 \
		sh -c 'ip addr add 1.2.3.4/32 dev lo && ip addr add 1.2.3.5/32 dev lo'
}

[[ $(docker inspect -f '{{.State.Running}}' "$C" 2>/dev/null) == true ]] || { docker rm -f "$C" >/dev/null 2>&1 || true; start; }

env=()
while read -r v; do
	case $v in
	PERF_DIR | RUN_DIR | PORT | STUB_PORT | S3 | S3_DELAY | PLC_PORT | METRICS_PORT | CPUS | LOAD_CPUS | COCOON_* | REF_* | ENV_* | LOADGEN_FLAGS | DUR | WARMUP | GOMAXPROCS | GOGC | LOG_DIR | LOG_LEVEL | NODE_DIR | MEM_LIMIT | LIVE_DIR | WRITE_MB)
		env+=(-e "$v") ;;
	esac
done < <(compgen -e)
exec docker exec -w "$PWD" "${env[@]}" -e HOME="$HOME" \
	-e NODE_DIR="${NODE_DIR:-$(dirname "$(readlink -f "$(command -v node)")")}" \
	"$C" sh -c 'umask 022 && exec "$@"' sh "$@"
