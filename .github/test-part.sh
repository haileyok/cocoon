#!/usr/bin/env bash
# Runs one part of a package's tests with the race detector. This is the first of four:
#
#   .github/test-part.sh ./server 0 4
#
# The tests are dealt out in the order of their list, so each is in exactly one part, and
# the slow ones of a file are in different parts.
set -euo pipefail
package=$1 part=$2 parts=$3
if ((part < 0 || part >= parts)); then
  echo "there is no part $part of $parts" >&2
  exit 2
fi

dir=$(go list -f '{{.Dir}}' "$package")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
go test -race -c -o "$work/tests" "$package"
cd "$dir" # where go test runs them

list() { "$work/tests" -test.list "$1" | grep -E '^(Test|Example|Fuzz)'; }
list . >"$work/all"
awk -v part="$part" -v parts="$parts" '(NR - 1) % parts == part' "$work/all" >"$work/part"
if ! [ -s "$work/part" ]; then
  echo "part $part of $parts has no tests" >&2
  exit 2
fi
pattern="^($(paste -sd '|' "$work/part"))\$"
list "$pattern" | diff "$work/part" - # else some would be left out without a word
echo "part $part of $parts: $(wc -l <"$work/part") of $(wc -l <"$work/all") tests"
"$work/tests" -test.paniconexit0 -test.timeout 30m -test.run "$pattern"
