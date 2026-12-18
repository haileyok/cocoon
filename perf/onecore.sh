#!/usr/bin/env bash
# The table that counts first: cocoon beside the
# reference, each with all its threads on the same CORES cores of this machine, whose
# sibling threads stay idle. The load generator, the AppView and the PLC directory run on others.
#
#   perf/onecore.sh TAG ROUNDS LABEL=BINARY...        inside bench.sh; labels full* run with SYNCHRONOUS_FULL
#   perf/onecore.sh one-dd8e 2 new=$B/next-dd8e full=$B/next-dd8e
#
# The first build runs twice in every round, the second time as LABELagain, so that lines.py
# can tell which rounds were steady enough to count. A build named same is taken for that instead.
#
# Environment:
#   CORES    1 (default), 2 or 4
#   LINES_   which lines of the list below, by a regular expression on NAME (default all)
#   CLIENTS  default "1 32"
#   NOREF    1 to leave the reference out
#   REFGC    1 to run the reference a second time, as refgc, and count its collector's time
#   ENV_<LABEL>  more environment for that build, e.g. ENV_new="GOMAXPROCS=2"
#   DUR, WARMUP, FROM   as in lines.sh
#   SYNCS    1 to count the syncs of each run and their time, see syncs.sh
#   ANSWERS  1 to ask each server the same things first and compare the answers (answers.py)
#   TRIAL    1 for a try outside the queue, in memory on the shared cores: its figures mean nothing
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $# -ge 3 ]] || { sed -n 2,25p "$0"; exit 2; }
tag=$1 rounds=$2; shift 2
cores=${CORES:-1}
export PERF_DIR=${ONE_DIR:-$HOME/cocoon-perf/passthrough/one}
if [[ ${TRIAL:-} ]]; then
	export PERF_DIR=/dev/shm/cocoon-passthrough/one CPUS=8-$((7 + cores)) LOAD_CPUS=0-7,24-31 NET_NAME=onecore-trial
	export NET_MOUNTS=/dev/shm/cocoon-passthrough:/dev/shm/cocoon-passthrough
else
	[[ -n ${COCOON_BENCH:-} ]] || { echo "only inside bench.sh, or with TRIAL=1" >&2; exit 1; }
	export CPUS=12-$((11 + cores)) LOAD_CPUS=$((12 + (cores > 2 ? cores : 2)))-23,$((36 + (cores > 2 ? cores : 2)))-47 NET_NAME=onecore
fi
export RUN_DIR=$PERF_DIR/run DUR=${DUR:-4s} WARMUP=${WARMUP:-1s} FROM=${FROM:-1}
mkdir -p "$PERF_DIR/bin" "$PERF_DIR/snapshots"
for x in abstat appviewstub loadgen plcstub s3stub snapsync; do go build -o "$PERF_DIR/bin/$x" "./perf/$x"; done
for s in cocoon-2kc ref-2kc; do ln -sfn "$HOME/cocoon-perf/scale/snapshots/$s" "$PERF_DIR/snapshots/$s"; done

# NAME WORKLOAD CLIENTS FLAGS; * marks what writes, which the FULL builds run too; - for $CLIENTS.
list='getRecord        op:repo.getRecord   -
listRecords50    op:repo.listRecords -
OAuth-getSession pt:oauth.getSession - |-sessions=32
timeline         pt:timeline         -
unreadCount      pt:unread           -
getBlob500       pt:getblob          - |-blob-bytes=500000
getRepo          op:getRepo          -
getRecord-beside-export op:repo.getRecord 1 |-beside-exports=1
*createRecord    creates             -
*createRecord-beside-export creates  1 |-beside-exports=1
*refreshSession  pt:refresh          -
*OAuth-refresh   pt:oauth.refresh    - |-sessions=32
*upload100       pt:upload           - |-blob-bytes=100000
*upload500       pt:upload           - |-blob-bytes=500000
*day             pt:day              -
*mixed           mixed               - |-sign-once
*firehose100     pt:fanout           8 |-writers=8|-consumers=100
*firehose1000    pt:fanout           8 |-writers=8|-consumers=1000
*firehose1000-20-a-second pt:fanout  8 |-writers=8|-consumers=1000|-write-rate=20'
lines='' writes=''
while read -r name workload clients flags; do
	[[ $name != \** ]] || writes+="|${name#\*}"
	name=${name#\*}
	[[ $name =~ ${LINES_:-.} ]] || continue
	[[ $clients != - ]] || clients=${CLIENTS:-1 32}
	for c in $clients; do lines+=" $name|$workload|$c$flags"; done
done <<<"$list"

args=() out=$RUN_DIR/results/$tag
if [[ " $*" != *" same="* ]]; then
	first=ENV_${1%%=*}
	[[ -z ${!first:-} ]] || declare -x "${first}again=${!first}"
	set -- "$@" "${1%%=*}again=${1#*=}"
fi
[[ ${NOREF:-} ]] || args+=(ref=ref@ref-2kc)
if [[ ${REFGC:-} ]]; then
	args+=(refgc=ref@ref-2kc)
	export ENV_refgc="NODE_OPTIONS=--require=$PWD/perf/refgc.cjs GC_FILE=$RUN_DIR/gc"
fi
for b in "$@"; do
	[[ -x ${b#*=} ]] || { echo "no build ${b#*=}" >&2; exit 1; }
	args+=("$b@cocoon-2kc")
	[[ $b != full* ]] || declare -x "ENV_${b%%=*}=COCOON_SQLITE_SYNCHRONOUS_FULL=true $(v=ENV_${b%%=*}; echo "${!v:-}")" "ONLY_${b%%=*}=^(${writes#|})\$"
done
only=(); for v in $(compgen -v ONLY_ || true); do only+=("$v=${!v}"); done
perf/net.sh stop
trap 'perf/net.sh stop; [[ -z ${syncs:-} ]] || kill "$syncs"' EXIT
if [[ ${SYNCS:-} ]]; then
	perf/syncs.sh & syncs=$!
	export LOADGEN_FLAGS="-window $RUN_DIR/window"
fi
date -u +"%FT%TZ, server on CPUs $CPUS, load on $LOAD_CPUS, ${DUR} a run"
hook=(); [[ -z ${HOOK:-} ]] || hook=(HOOK="$HOOK"); [[ -z ${ANSWERS:-} ]] || hook=(HOOK="$PWD/perf/answers.py ask")
perf/net.sh env BY=lines.sh FROM="$FROM" "${hook[@]}" "${only[@]}" perf/pt.sh "$tag" "$rounds" "$lines" "${args[@]}"
[[ -z ${ANSWERS:-} ]] || for b in "$@"; do echo "ref and ${b%%=*}:"; python3 -I perf/answers.py compare ref "${b%%=*}"; done
python3 -I perf/lines.py "$out" >"$out.md"
cat "$out.md"
[[ -z ${SYNCS:-} ]] || tail -n +1 "$out"/*.syncs
