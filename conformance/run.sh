#!/usr/bin/env bash
# Starts the pair if it isn't running, checks that it works, and compares.
#
#   ./run.sh               the reference and cocoon
#   ./run.sh self-test     the reference and itself: there must be no difference
#   ./run.sh mutants       cocoon and broken copies of it: each must be caught
#
# Other arguments go to the differ, such as -run 'repo/' or -compare old.json.
set -euo pipefail
cd "$(dirname "$0")"

# -list needs no servers.
for arg in "$@"; do
	case "$arg" in -list | --list) exec go run . -list ;; esac
done

# Each worktree has a pair of its own, named after it. Ports are not guessed: if
# someone has them, docker says so.
export CONF_NAME="${CONF_NAME:-$(basename "$(cd .. && pwd)")}" CONF_PORT="${CONF_PORT:-27100}"
case "${1:-}" in
self-test)
	shift
	export A=ref B=ref CONF_NAME="$CONF_NAME-self" CONF_PORT=$((CONF_PORT + 10))
	;;
mutants)
	shift
	exec ./mutants.sh "$@"
	;;
esac

export CPUS="${CPUS:-0-11,24-35}"
state="${CONF_HOME:-$HOME/cocoon-perf/conformance}/state/$CONF_NAME"

# A second run would stop the first one's servers under it. The differ inherits
# the lock, so it lasts until the comparison ends.
mkdir -p "$state"
exec 9>"$state/lock"
flock -n 9 || {
	echo "run.sh: another run is using the pair $CONF_NAME. Set CONF_NAME, and CONF_PORT to the first of four free ports, for a pair of your own." >&2
	exit 2
}

# Always a fresh pair: what an earlier run left behind would show up as
# differences, and this rebuilds cocoon. The pair stays up afterwards, for a
# closer look; "pair.sh stop" ends it.
./pair.sh restart
./pair.sh check
set -a
eval "$(./pair.sh env)"
set +a
taskset -c "$CPUS" go build -o "$state/differ" .
exec taskset -c "$CPUS" "$state/differ" -out "$state" "$@"
