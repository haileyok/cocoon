#!/usr/bin/env bash
# The cores of this machine that others use least: watches for SECONDS and prints two lists of CPUs,
# COUNT cores without their sibling threads for the server, and all other cores with theirs for the load.
#
#   perf/quietcores.sh COUNT SECONDS 12-23        the cores to choose from, by their first threads
set -euo pipefail
[[ $# == 3 ]] || { sed -n 2,6p "$0"; exit 2; }
used() { awk '/^cpu[0-9]/ { print substr($1, 4), $2 + $3 + $4 + $7 + $8 + $9 }' /proc/stat; }
cores=$(for c in $(seq "${3%-*}" "${3#*-}"); do echo "$c $(cat "/sys/devices/system/cpu/cpu$c/topology/thread_siblings_list")"; done)
before=$(used); sleep "$2"; after=$(used)
awk -v count="$1" -v s="$2" '
	FILENAME == ARGV[1] { b[$1] = $2; next }
	FILENAME == ARGV[2] { b[$1] = $2 - b[$1]; next }
	{ split($2, t, "[,-]"); n++; core[n] = $1; sib[n] = t[1] == $1 ? t[2] : t[1]; own[n] = b[core[n]] / s; other[n] = b[sib[n]] / s }
	END {
		for (k = 1; k <= n; k++) {
			best = 0
			for (i = 1; i <= n; i++) if (!(i in taken) && (!best || own[i] + other[i] < own[best] + other[best])) best = i
			taken[best] = 1
			if (k <= count) { cpus = cpus "," core[best]; printf "CPU %d was %.0f%% busy, its sibling %.0f%%\n", core[best], own[best], other[best] >"/dev/stderr" }
			else load = load "," core[best] "," sib[best]
		}
		print substr(cpus, 2), substr(load, 2)
	}' <(echo "$before") <(echo "$after") <(echo "$cores")
