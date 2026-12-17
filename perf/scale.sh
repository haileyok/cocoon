#!/usr/bin/env bash
# Data for as many accounts as a large server has, the same for cocoon and the
# reference PDS. See perf/README.md.
#
#   perf/scale.sh base                    make the empty states that the data goes into
#   perf/scale.sh make NAME [flags]       write the snapshots cocoon-NAME and ref-NAME;
#                                         flags are scalegen's, e.g. -accounts 100000
#
# Environment: PERF_DIR as in run-cocoon.sh, on a disk: 100,000 accounts need
# about 250 GB there while they are made. MAKE_CPUS is a taskset CPU list.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export PERF_DIR=${PERF_DIR:?set it to a directory on a disk}
export RUN_DIR=${RUN_DIR:-$PERF_DIR/run}
BASE=$PERF_DIR/base
pin=(${MAKE_CPUS:+taskset -c $MAKE_CPUS})

# Each server makes its own empty databases and keys. The reference makes an
# account's store with the account, so it gets one, which is then emptied.
base() {
	if "$here/net.sh" curl -s -o /dev/null http://127.0.0.1:2583/xrpc/_health; then
		echo "a server is running in this worktree's container: stop it first" >&2
		exit 1
	fi
	rm -rf "$BASE"
	mkdir -p "$BASE/run" "$PERF_DIR/bin"
	"${pin[@]}" "$here/run-cocoon.sh" build
	(cd "$here/.." && "${pin[@]}" go build -o "$PERF_DIR/bin/scalegen" ./perf/scalegen)
	local s
	for s in cocoon ref account; do
		mkdir -p "$BASE/tmp-$s"
		ln -sfn "$PERF_DIR/bin" "$BASE/tmp-$s/bin"
	done
	PERF_DIR=$BASE/tmp-cocoon RUN_DIR=$BASE/run "$here/net.sh" "$here/run-cocoon.sh" start
	PERF_DIR=$BASE/tmp-cocoon RUN_DIR=$BASE/run "$here/net.sh" "$here/run-cocoon.sh" stop
	PERF_DIR=$BASE/tmp-ref RUN_DIR=$BASE/run "$here/net.sh" "$here/run-ref.sh" start
	PERF_DIR=$BASE/tmp-ref RUN_DIR=$BASE/run "$here/net.sh" "$here/run-ref.sh" stop
	PERF_DIR=$BASE/tmp-account RUN_DIR=$BASE/run "$here/net.sh" "$here/run-ref.sh" start
	"$here/net.sh" curl -sf -o /dev/null -H 'content-type: application/json' \
		-d '{"handle":"u000000.perf.test","email":"base@perf.test","password":"perf-password-1"}' \
		http://127.0.0.1:2583/xrpc/com.atproto.server.createAccount
	PERF_DIR=$BASE/tmp-account RUN_DIR=$BASE/run "$here/net.sh" "$here/run-ref.sh" stop
	mv "$BASE/tmp-cocoon/state" "$BASE/cocoon"
	mv "$BASE/tmp-ref/state" "$BASE/ref"
	python3 - "$BASE"/tmp-account/state/data/actors/*/*/store.sqlite "$BASE/store.sqlite" "$BASE"/{cocoon,ref}/data/*.{db,sqlite} <<'PY'
import os, sqlite3, sys, shutil
src, dst, *others = sys.argv[1:]
for f in others:
    if os.path.exists(f):  # the last connection takes the log into the file
        db = sqlite3.connect(f)
        db.execute("PRAGMA journal_mode=DELETE")
        db.close()
shutil.copy(src, dst)
db = sqlite3.connect(dst, isolation_level=None)
for (t,) in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'kysely_%'").fetchall():
    db.execute(f'DELETE FROM "{t}"')
db.execute("PRAGMA journal_mode=DELETE")
db.execute("VACUUM")
db.close()
PY
	rm -rf "$BASE"/tmp-* "$BASE/cocoon/plc-ops.jsonl" "$BASE/ref/plc-ops.jsonl"
	echo "made $BASE"
}

make() {
	[[ -n ${1:-} ]] || { echo "usage: $0 make NAME [flags]" >&2; exit 2; }
	[[ -d $BASE/ref ]] || base
	(cd "$here/.." && "${pin[@]}" go build -o "$PERF_DIR/bin/scalegen" ./perf/scalegen)
	mkdir -p "$PERF_DIR/snapshots"
	local name=$1
	shift
	"${pin[@]}" "$PERF_DIR/bin/scalegen" make -base "$BASE" -out "$PERF_DIR/snapshots" -name "$name" "$@"
	sync -f "$PERF_DIR/snapshots"
	du -sh "$PERF_DIR/snapshots/cocoon-$name" "$PERF_DIR/snapshots/ref-$name"
}

case ${1:-} in
base) base ;;
make) shift; make "$@" ;;
*)
	sed -n '2,12p' "$0"
	exit 2
	;;
esac
