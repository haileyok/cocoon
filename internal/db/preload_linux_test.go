package db

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// cachedShare returns how much of the file the page cache holds, from 0 to 1.
func cachedShare(t *testing.T, path string) float64 {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() // nobody has locks on it here
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	m, err := syscall.Mmap(int(f.Fd()), 0, int(info.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(m) //nolint:errcheck // test cleanup
	pages := make([]byte, (len(m)+os.Getpagesize()-1)/os.Getpagesize())
	if _, _, errno := syscall.Syscall(syscall.SYS_MINCORE, uintptr(unsafe.Pointer(&m[0])), uintptr(len(m)), uintptr(unsafe.Pointer(&pages[0]))); errno != 0 {
		t.Fatal(errno)
	}
	n := 0
	for _, p := range pages {
		n += int(p & 1)
	}
	return float64(n) / float64(len(pages))
}

func TestPreloadReadsTheWholeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	p := openPool(t, path)
	writePages(t, p, 8000)
	if _, err := p.ExecContext(t.Context(), "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	f, err := openForever(t.Context(), p.DB)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	writePages(t, p, 2000)
	wal, err := os.OpenFile(path+"-wal", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	if err := wal.Sync(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []*os.File{f, wal} {
		if err := unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED); err != nil {
			t.Fatal(err)
		}
		if share := cachedShare(t, f.Name()); share > 0.1 {
			t.Skipf("%.0f%% of %s stay cached here: is it in memory?", 100*share, f.Name())
		}
	}
	done, err := Preload(t.Context(), p.DB, One)
	if err != nil || !done.Done || done.Size < 38e6 {
		t.Fatalf("%+v, %v", done, err)
	}
	for _, file := range []string{path, path + "-wal"} {
		if share := cachedShare(t, file); share < 1 {
			t.Errorf("%.0f%% of %s cached", 100*share, file)
		}
	}
}

// Whatever becomes of it, reading the file ahead must not cost SQLite its locks: see
// TestSyncKeepsLocks.
func TestPreloadKeepsLocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	p := openPool(t, path)
	writePages(t, p, 1)
	available := availableMemory
	t.Cleanup(func() { availableMemory = available })
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	noRoom := errors.New("no idea")
	for name, c := range map[string]struct {
		ctx  context.Context
		room int64
		err  error
		done bool
	}{
		"read":      {t.Context(), math.MaxInt64, nil, true},
		"too large": {t.Context(), 1000, nil, false},
		"unknown":   {t.Context(), 0, noRoom, false},
		"cancelled": {cancelled, math.MaxInt64, context.Canceled, false},
	} {
		availableMemory = func() (int64, error) {
			if name == "unknown" {
				return 0, noRoom
			}
			return c.room, nil
		}
		writeFor(t, p, 4, 100*time.Millisecond)
		got, err := Preload(c.ctx, p.DB, Tenth)
		// No pause follows a file's last turn, and files as small as these have only one or
		// two. On a busy machine such a turn can take longer than all the pauses.
		for try := 0; try < 20 && err == nil && got.Paused < got.Took/2; try++ {
			got, err = Preload(c.ctx, p.DB, Tenth)
		}
		if !errors.Is(err, c.err) || got.Done != c.done || c.done && (got.Paused < got.Took/2 || got.Paused >= got.Took) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		out, err := walChild(t, path, "lock")
		if want := fmt.Sprintf("holder true %d\n", os.Getpid()); err != nil || !strings.Contains(out, want) {
			t.Fatalf("%s: another process sees no lock: %v: %s", name, err, out)
		}
	}
	keptOpen.Lock()
	defer keptOpen.Unlock()
	same := 0
	for _, f := range keptOpen.files {
		if f.Name() == path {
			same++
		}
	}
	if same != 1 {
		t.Errorf("the file is open %d times", same)
	}
}

func TestPreloadInMemory(t *testing.T) {
	p := openPool(t, ":memory:")
	if got, err := Preload(t.Context(), p.DB, One); err != nil || got != (Preloaded{}) {
		t.Fatalf("%+v, %v", got, err)
	}
}

func TestMemoryRoom(t *testing.T) {
	const mib = 1 << 20
	meminfo := "MemTotal:       99999999 kB\nMemFree:          100000 kB\nMemAvailable:    2097152 kB\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  int64 // -1 for an error
	}{
		"nothing known":           {nil, -1},
		"no groups":               {map[string]string{"proc/meminfo": meminfo}, 2048 * mib},
		"old kernel":              {map[string]string{"proc/meminfo": "MemTotal: 1 kB\n"}, -1},
		"no limit, version 2":     {map[string]string{"proc/meminfo": meminfo, "proc/self/cgroup": "0::/\n", "sys/fs/cgroup/memory.max": "max\n", "sys/fs/cgroup/memory.current": "5\n"}, 2048 * mib},
		"top group of the system": {map[string]string{"proc/meminfo": meminfo, "proc/self/cgroup": "0::/user.slice\n", "sys/fs/cgroup/memory.stat": "active_file 5\n"}, 2048 * mib},
		// 1 GB, of which 700 MB are in use, 500 MB of that by the page cache.
		"container, version 2": {map[string]string{
			"proc/meminfo": meminfo, "proc/self/cgroup": "0::/\n",
			"sys/fs/cgroup/memory.max": "1073741824\n", "sys/fs/cgroup/memory.high": "max\n", "sys/fs/cgroup/memory.current": "734003200\n",
			"sys/fs/cgroup/memory.stat": "anon 209715200\nfile 524288000\ninactive_file 314572800\nactive_file 209715200\ninactive_anon 1\n",
		}, 824 * mib},
		"memory.high is lower": {map[string]string{
			"proc/meminfo": meminfo, "proc/self/cgroup": "0::/\n",
			"sys/fs/cgroup/memory.max": "1073741824\n", "sys/fs/cgroup/memory.high": "536870912\n", "sys/fs/cgroup/memory.current": "104857600\n",
		}, 412 * mib},
		"the parent has the limit": {map[string]string{
			"proc/meminfo": meminfo, "proc/self/cgroup": "0::/a/b\n",
			"sys/fs/cgroup/a/b/memory.max": "max\n", "sys/fs/cgroup/a/b/memory.current": "1\n",
			"sys/fs/cgroup/a/memory.max": "1073741824\n", "sys/fs/cgroup/a/memory.current": "1048576\n",
		}, 1023 * mib},
		"more in use than allowed": {map[string]string{
			"proc/meminfo": meminfo, "proc/self/cgroup": "0::/\n", "sys/fs/cgroup/memory.max": "1000\n", "sys/fs/cgroup/memory.current": "2000\n",
		}, 0},
		"a limit but no use": {map[string]string{"proc/meminfo": meminfo, "proc/self/cgroup": "0::/\n", "sys/fs/cgroup/memory.max": "1000\n"}, -1},
		"container, version 1": {map[string]string{
			"proc/meminfo": meminfo, "proc/self/cgroup": "12:cpu,cpuacct:/docker/x\n4:memory:/docker/x\n1:name=systemd:/docker/x\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes": "1073741824\n", "sys/fs/cgroup/memory/memory.usage_in_bytes": "734003200\n",
			"sys/fs/cgroup/memory/memory.stat": "cache 1\nactive_file 1\ntotal_inactive_file 314572800\ntotal_active_file 209715200\n",
		}, 824 * mib},
		"no limit, version 1": {map[string]string{
			"proc/meminfo": meminfo, "proc/self/cgroup": "4:memory:/\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n", "sys/fs/cgroup/memory/memory.usage_in_bytes": "1\n",
		}, 2048 * mib},
	} {
		root := t.TempDir()
		for file, text := range c.files {
			file = filepath.Join(root, file)
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got, err := memoryRoom(root)
		if err != nil {
			got = -1
		}
		if got != c.want {
			t.Errorf("%s: %d MiB (%v), want %d", name, got/mib, err, c.want/mib)
		}
	}
	if got, err := memoryRoom("/"); err != nil || got <= 0 {
		t.Errorf("here: %d, %v", got, err)
	}
}
