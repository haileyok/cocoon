#!/usr/bin/env bash
# onecore.sh's table for 100,000 accounts whose data isn't in memory: getRecord, full pages
# of listRecords and createRecord, 32 clients, each server with 12 GB for itself and the page cache.
# Every server gets the same requests in the same order from the same state, so that none
# has more in memory only because it was faster. The first build runs twice in every round, so
# that lines.py can tell which rounds were steady enough to count.
#
#   perf/onecold.sh TAG ROUNDS LABEL=BINARY...        inside bench.sh; labels full* run with SYNCHRONOUS_FULL
#
# Environment: CORES, NOREF, FROM, LINES_ as in onecore.sh, and
#   GETS, LISTS, CREATES   how many requests of each (default 15000, 4000, 4000)
#   WARM=1   creates only, once 9,000 of them have brought in what is needed often: 10,000
#            with 32 clients, 5,000 with one. WARM="3000 3000 500" for other numbers
#   SYNCS=1  count the syncs of each run and their time, see syncs.sh
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $# -ge 3 ]] || { sed -n 2,14p "$0"; exit 2; }
[[ -n ${COCOON_BENCH:-} ]] || { echo "only inside bench.sh" >&2; exit 1; }
tag=$1 rounds=$2; shift 2
cores=${CORES:-1} S=$HOME/cocoon-perf/scale K=$HOME/cocoon-perf/perf-profile
export PERF_DIR=${ONE_DIR:-$HOME/cocoon-perf/passthrough/one} NET_NAME=onecore LIVE_DIR=$S/live MEM_LIMIT=12G WRITE_MB=200
read -r CPUS LOAD_CPUS < <(perf/quietcores.sh "$cores" 60 12-23)
export CPUS LOAD_CPUS
# The servers' logs go to memory: on the disk that holds the data, requests would wait for others' writes.
export LOG_DIR=/dev/shm/cocoon-passthrough/logs/$NET_NAME NET_MOUNTS=/dev/shm/cocoon-passthrough:/dev/shm/cocoon-passthrough
export RUN_DIR=$PERF_DIR/run DUR=400s WARMUP=0s FROM=${FROM:-1}
mkdir -p "$PERF_DIR/bin" "$PERF_DIR/snapshots" "$LOG_DIR"
for x in abstat appviewstub loadgen plcstub s3stub snapsync; do go build -o "$PERF_DIR/bin/$x" "./perf/$x"; done
coc=cocoon-100k-checked
for s in $coc ref-100k; do ln -sfn "$(readlink -f "$S/snapshots/$s")" "$PERF_DIR/snapshots/$s"; done
lines=''
for l in "getRecord-cold|cold-gets|32|-keys=$K/run/keys-100k.txt|-n=${GETS:-15000}" \
	"listRecords50-cold|cold-lists|32|-keys=$K/run/lists-50.txt|-n=${LISTS:-4000}" \
	"createRecord-cold|same-creates|32|-n=${CREATES:-4000}"; do
	[[ ${l%%|*} =~ ${LINES_:-.} ]] && lines+=" $l"
done
if [[ ${WARM:-} ]]; then
	[[ $WARM != 1 ]] || WARM='9000 10000 5000'
	read -r first many one <<<"$WARM"
	lines=" first|same-creates|32|-n=$first createRecord|same-creates|32|-from=$first|-n=$many createRecord|same-creates|1|-from=$((first + many))|-n=$one"
fi
args=() out=$RUN_DIR/results/$tag
[[ ${NOREF:-} ]] || args+=(ref=ref@ref-100k)
first=ENV_${1%%=*}
[[ -z ${!first:-} ]] || declare -x "${first}again=${!first}"
set -- "$@" "${1%%=*}again=${1#*=}"
for b in "$@"; do
	[[ -x ${b#*=} ]] || { echo "no build ${b#*=}" >&2; exit 1; }
	args+=("$b@$coc")
	[[ $b != full* ]] || declare -x "ENV_${b%%=*}=COCOON_SQLITE_SYNCHRONOUS_FULL=true $(v=ENV_${b%%=*}; echo "${!v:-}")"
done
perf/net.sh stop
trap 'perf/net.sh stop; [[ -z ${syncs:-} ]] || kill "$syncs"' EXIT
if [[ ${SYNCS:-} ]]; then
	perf/syncs.sh & syncs=$!
	export LOADGEN_FLAGS="-window $RUN_DIR/window"
fi
date -u +"%FT%TZ, server on CPUs $CPUS, load on $LOAD_CPUS, $MEM_LIMIT, logs in $LOG_DIR"
perf/net.sh env BY=lines.sh FROM="$FROM" HOOK="$PWD/perf/evict.sh" perf/pt.sh "$tag" "$rounds" "$lines" "${args[@]}"
python3 -I perf/lines.py "$out" >"$out.md"
cat "$out.md"
[[ -z ${SYNCS:-} ]] || tail -n +1 "$out"/*.syncs
