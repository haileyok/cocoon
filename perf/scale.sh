#!/usr/bin/env bash
# Data for as many accounts as a large server has, the same for cocoon and the
# reference PDS. See perf/README.md.
#
#   perf/scale.sh base                    make the empty states that the data goes into
#   perf/scale.sh make NAME [flags]       write the snapshots cocoon-NAME and ref-NAME;
#                                         flags are scalegen's, e.g. -accounts 100000
#   perf/scale.sh spaces NAME [flags]     add spaces to both, through the servers
#   perf/scale.sh retime NAME             move both to the present: the times in the
#                                         event logs, and new tokens for 90 days
#   perf/scale.sh finish NAME             write both snapshots' index for a quick
#                                         restore, and make them read-only
#   perf/scale.sh check NAME [REPOS] [WRITES]   start each server on its set, and
#                                         compare what they serve (0: all repos)
#
# Environment: PERF_DIR as in run-cocoon.sh, on a disk: 100,000 accounts need
# about 250 GB there while they are made. MAKE_CPUS is a taskset CPU list.
# Every command notes its start and end in $PERF_DIR/run-log.txt.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export PERF_DIR=${PERF_DIR:?set it to a directory on a disk}
export RUN_DIR=${RUN_DIR:-$PERF_DIR/run}
BASE=$PERF_DIR/base
pin=(${MAKE_CPUS:+taskset -c $MAKE_CPUS})
gen=$PERF_DIR/bin/scalegen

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

need() {
	[[ -n ${1:-} && -d $PERF_DIR/snapshots/cocoon-$1 && -d $PERF_DIR/snapshots/ref-$1 ]] || { echo "no set ${1:-} in $PERF_DIR/snapshots" >&2; exit 2; }
}

# Spaces go into the snapshots themselves: a server runs on each for a while.
spaces() {
	need "${1:-}"
	local name=$1 s dir
	shift
	for s in cocoon ref; do
		dir=$BASE/spaces-$s
		rm -rf "$dir"
		mkdir -p "$dir"
		ln -s "$PERF_DIR/bin" "$dir/bin"
		ln -s "$PERF_DIR/snapshots/$s-$name" "$dir/state"
		PERF_DIR=$dir "$here/net.sh" "$here/run-$s.sh" start
		"$here/net.sh" "${pin[@]}" "$gen" spaces -seed "$dir/state/seed.json" "$@"
		PERF_DIR=$dir "$here/net.sh" "$here/run-$s.sh" stop
		rm -rf "$dir"
		python3 - "$PERF_DIR/snapshots/$s-$name/data" <<'PY'
import pathlib, sqlite3, sys
for wal in pathlib.Path(sys.argv[1]).rglob("*-wal"):  # the last connection takes it into the file
    db = sqlite3.connect(str(wal)[:-4])
    db.execute("SELECT count(*) FROM sqlite_master").fetchall()
    print(wal, db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall())
    db.close()
PY
	done
}

retime() {
	need "${1:-}"
	local s
	for s in cocoon ref; do
		chmod -R u+w "$PERF_DIR/snapshots/$s-$1"
		"${pin[@]}" "$gen" retime -state "$PERF_DIR/snapshots/$s-$1"
	done
	finish "$1"
}

finish() {
	need "${1:-}"
	local s
	for s in cocoon ref; do
		chmod -R u+w "$PERF_DIR/snapshots/$s-$1"
		"${pin[@]}" "$PERF_DIR/bin/snapsync" index "$PERF_DIR/snapshots/$s-$1"
		chmod -R a-w "$PERF_DIR/snapshots/$s-$1"
	done
}

check() {
	need "${1:-}"
	local s out=$PERF_DIR/check
	mkdir -p "$out"
	for s in cocoon ref; do
		"$here/net.sh" "$here/run-$s.sh" restore "$s-$1"
		"$here/net.sh" "$here/run-$s.sh" start
		"$here/net.sh" "${pin[@]}" "$gen" check -seed "$PERF_DIR/state/seed.json" -directory "$PERF_DIR/state/plc-ops.jsonl" \
			-out "$out/$s-$1.txt" -repos "${2:-0}" -write "${3:-100}"
		"$here/net.sh" "$here/run-$s.sh" stop
	done
	cmp "$out/cocoon-$1.txt" "$out/ref-$1.txt"
	echo "both servers serve the same $(wc -l <"$out/ref-$1.txt") repos"
}

case ${1:-} in
base | make | spaces | retime | finish | check)
	echo "$(date -u +%FT%TZ) start $*" >>"$PERF_DIR/run-log.txt"
	what="$1 ${2:-}"
	trap 'code=$?; echo "$(date -u +%FT%TZ) end   $what (exit $code)" >>"$PERF_DIR/run-log.txt"' EXIT
	"$@"
	;;
*)
	sed -n '2,21p' "$0"
	exit 2
	;;
esac
