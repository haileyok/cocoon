#!/usr/bin/env bash
#
# Counts the instructions the server executes while a load generator measures.
# CPU time per request changes with whatever else the machine is doing;
# instructions hardly do, so results from different days can be compared.
#
#   perf/instructions.sh &            on the host, not under net.sh
#   LOADGEN_FLAGS="-window $RUN_DIR/window" perf/net.sh perf/ab.sh ...
#   kill %1
#
# It needs sudo for perf. When loadgen writes its -window file, it counts for
# most of that time and writes RESULT.json.insn beside the result:
# "SECONDS USER KERNEL".
set -euo pipefail
RUN_DIR=${RUN_DIR:-/tmp/cocoon-perf}
rm -f "$RUN_DIR/window"
while sleep 0.05; do
	[[ -f $RUN_DIR/window ]] || continue
	read -r pid secs out <"$RUN_DIR/window"
	rm -f "$RUN_DIR/window"
	secs=$(awk -v s="$secs" 'BEGIN { print (s > 3 ? s - 1 : s * 0.7) }')
	sudo -n perf stat -x, -e instructions:u,instructions:k -p "$pid" -- sleep "$secs" 2>&1 >/dev/null |
		awk -F, -v s="$secs" '$3 ~ /:u/ { u = $1 } $3 ~ /:k/ { k = $1 } END { print s, u, k }' >"$out.insn"
done
