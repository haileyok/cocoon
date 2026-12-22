#!/usr/bin/env bash
# Counts the server's syncs for 6 seconds of each run that writes a -window file (see
# instructions.sh, which works the same way), and how long they took. It writes
# RESULT.json.syncs: "SYNCS A SECOND, MILLISECONDS EACH". On the host, and it needs sudo for perf.
set -euo pipefail
rm -f "$RUN_DIR/window"
while sleep 0.05; do
	[[ -f $RUN_DIR/window ]] || continue
	read -r pid _ out <"$RUN_DIR/window"
	rm -f "$RUN_DIR/window"
	{ sudo -n timeout -s INT 6 perf trace -s -e fdatasync,fsync -p "$pid" 2>&1 || true; } |
		awk '$1 ~ /^f(data)?sync$/ { n += $2; ms += $4 } END { printf "%.1f %.3f\n", n / 6, n ? ms / n : 0 }' >"$out.syncs"
done
