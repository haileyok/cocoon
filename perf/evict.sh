#!/usr/bin/env bash
# HOOK of lines.sh for cold runs: drop from the page cache what the start of the server has read there.
name=cocoon files=cocoon.db
[[ $1 != ref* ]] || name=ref files="account.sqlite did_cache.sqlite sequencer.sqlite"
cd "$PERF_DIR/state/data" && python3 -I - "$(cat "$RUN_DIR/$name.pid")" $files <<'P'
import os, sys
read = next(int(l.split()[1]) for l in open(f"/proc/{sys.argv[1]}/io") if l.startswith("read_bytes"))
for f in sys.argv[2:]:
    d = os.open(f, os.O_RDONLY)
    os.fdatasync(d)
    os.posix_fadvise(d, 0, 0, os.POSIX_FADV_DONTNEED)
    os.close(d)
print(f"the start read {read / 1e6:,.0f} MB from the disk")
P
! command -v fincore >/dev/null || (cd "$PERF_DIR/state/data" && echo "still in memory: $(fincore -n -o RES,FILE $files | tr -s ' \n' ' ')")
