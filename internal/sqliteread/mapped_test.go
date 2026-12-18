package sqliteread

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// mapDB has p read from a mapping of its file, and counts its failures.
func mapDB(t testing.TB, p *Pool) (m *Mapping, failures *atomic.Int64) {
	t.Helper()
	f, err := os.Open(p.path) // and never closed, which would drop SQLite's locks
	if err != nil {
		t.Fatal(err)
	}
	failures = new(atomic.Int64)
	m, err = Map(f, func() { failures.Add(1) })
	if errors.Is(err, syscall.ENOTSUP) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	p.ReadFrom(m)
	return m, failures
}

// dropCaches has all connections read their pages again, as any commit does.
func dropCaches(t testing.TB, w *sql.DB) {
	t.Helper()
	mustExec(t, w, "INSERT OR REPLACE INTO t VALUES (0, random())")
}

// readCalls returns how many system calls for reading this process has made.
func readCalls(t testing.TB) int {
	t.Helper()
	b, err := os.ReadFile("/proc/self/io")
	if err != nil {
		t.Skip(err)
	}
	m := regexp.MustCompile(`syscr: (\d+)`).FindSubmatch(b)
	n, err := strconv.Atoi(string(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// fill writes the rows from first to last, about three to a page of 4 KB, with the
// content that rowOf returns.
func fill(t testing.TB, w *sql.DB, first, last, version int) {
	t.Helper()
	tx, err := w.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for k := first; k <= last; k++ {
		if _, err := tx.Exec("INSERT OR REPLACE INTO t VALUES (?, ?)", k, rowOf(k, version)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func rowOf(k, version int) string {
	return strings.Repeat(fmt.Sprintf("%08d %06d ", k, version), 75)
}

func checkpoint(t testing.TB, w *sql.DB) {
	t.Helper()
	var busy, total, copied int
	if err := w.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &total, &copied); err != nil || busy != 0 {
		t.Fatalf("checkpoint: busy %d, %v", busy, err)
	}
}

var oneRow = NewQuery("SELECT v FROM t WHERE k = ?")

func checkRow(t testing.TB, p *Pool, k, version int) {
	t.Helper()
	r := mustQuery(t, p, oneRow, k)
	defer r.Close()
	if !r.Next() {
		t.Fatalf("no row %d", k)
	}
	if got := r.String(); got != rowOf(k, version) {
		t.Fatalf("row %d is %.30q, not %.30q", k, got, rowOf(k, version))
	}
}

// TestMapping: what others write is in the mapping at once, also what the file grows by,
// and what a VACUUM cuts off is no loss. No page costs more than two system calls.
func TestMapping(t *testing.T) {
	path, w, p := newDB(t)
	m, failures := mapDB(t, p) // the file has two pages
	version := 0
	check := func(last int) {
		t.Helper()
		for k := 1; k <= last; k += 7 {
			checkRow(t, p, k, version)
		}
	}
	size := func() int64 {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Size()
	}
	for _, last := range []int{1, 500, 3000, 6000} {
		version++
		fill(t, w, 1, last, version)
		check(last) // from the WAL
		checkpoint(t, w)
		check(last)
	}
	// Each commit of another connection makes SQLite drop its cache.
	calls := func(p *Pool) (n int) {
		for k := 1; k <= 1000; k++ {
			mustExec(t, w, "UPDATE t SET v = ? WHERE k = 6000", rowOf(6000, k))
			counting := readCalls(t)
			before := readCalls(t)
			checkRow(t, p, k, version)
			n += readCalls(t) - before - (before - counting)
		}
		return n
	}
	plain := NewPool(path)
	t.Cleanup(plain.Close)
	calls(p)
	calls(p) // each page twice
	// The first page always takes one. Then there are the root of the table and a leaf.
	if n, of := calls(p), calls(plain); n > 1100 || of < 2900 {
		t.Errorf("1000 queries made %d system calls to read, and without a mapping %d", n, of)
	}

	full := size()
	mustExec(t, w, "DELETE FROM t WHERE k > 1000")
	mustExec(t, w, "VACUUM")
	checkpoint(t, w)
	if size() > full/2 {
		t.Fatalf("the file has %d bytes after VACUUM, and had %d", size(), full)
	}
	check(1000)
	version++
	fill(t, w, 1, 4000, version)
	checkpoint(t, w)
	check(4000)

	if m.failures() != 0 || failures.Load() != 0 {
		t.Errorf("%d failures, %d reported", m.failures(), failures.Load())
	}
}

// TestMappingLeavesTheDisk: a page is read by a system call twice, as the system notices
// then whether someone reads in order, and reads no more than that needs. From then on it
// comes from the mapping, until the system needs the memory for other things. With Look
// the mapping has everything that is cached. A page is cached if all of its parts are.
func TestMappingLeavesTheDisk(t *testing.T) {
	t.Setenv("TMPDIR", "/var/tmp") // /tmp can be in memory, where nothing drops the cache
	t.Run("pages of 4 KB", func(t *testing.T) { leavesTheDisk(t, 4096, 0) })
	t.Run("the first part of pages is cached", func(t *testing.T) { leavesTheDisk(t, 65536, os.Getpagesize()) })
}

// counted returns how many pages of memory count as cached.
func (m *Mapping) counted() (n int) {
	info, err := m.file.Stat()
	if err != nil {
		panic(err)
	}
	for _, b := range unsafe.Slice((*uint64)(m.m.cached), info.Size()/int64(os.Getpagesize())/64+1) {
		n += bits.OnesCount64(b)
	}
	return n
}

func leavesTheDisk(t *testing.T, pageSize, kept int) {
	path, w, p := newDB(t)
	mustExec(t, w, "PRAGMA journal_mode = DELETE")
	mustExec(t, w, fmt.Sprintf("PRAGMA page_size = %d", pageSize))
	mustExec(t, w, "VACUUM")
	mustExec(t, w, "PRAGMA journal_mode = WAL")
	m, _ := mapDB(t, p)
	const last = 30000
	fill(t, w, 1, last, 1)
	checkpoint(t, w)
	f, err := os.OpenFile(path, os.O_RDWR, 0) // never closed either
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil { // or its pages stay in the cache
		t.Fatal(err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	const random, dontNeed = 1, 4 // POSIX_FADV_*
	for _, advice := range []uintptr{random, dontNeed} {
		if _, _, errno := syscall.Syscall6(syscall.SYS_FADVISE64, f.Fd(), 0, 0, advice, 0, 0); errno != 0 {
			t.Fatal(errno)
		}
	}
	for at := int64(0); kept > 0 && at < info.Size(); at += int64(pageSize) {
		if _, err := f.ReadAt(make([]byte, kept), at); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Look(t.Context()); err != nil {
		t.Fatal(err)
	}
	bits := unsafe.Slice((*uint64)(m.m.cached), info.Size()/int64(os.Getpagesize())/64+1)
	for i := range info.Size() / int64(os.Getpagesize()) {
		if got, want := bits[i/64]>>(i%64)&1 == 1, kept > 0 && i*int64(os.Getpagesize())%int64(pageSize) == 0; got != want {
			t.Fatalf("page %d counts as cached: %v", i, got)
		}
	}
	keys := rand.Perm(last)[:200]
	read := func() (calls, faults int) {
		var before, after syscall.Rusage
		syscall.Getrusage(syscall.RUSAGE_SELF, &before)
		calls = readCalls(t)
		for _, k := range keys {
			checkRow(t, p, k+1, 1)
		}
		calls = readCalls(t) - calls
		syscall.Getrusage(syscall.RUSAGE_SELF, &after)
		return calls, int(after.Majflt - before.Majflt)
	}
	calls, faults := read()
	if faults > 20 {
		t.Errorf("%d faults read from the disk, and %d system calls", faults, calls)
	} else if calls < 100 {
		t.Skipf("%d system calls to read: the file is still cached", calls)
	}
	dropCaches(t, w)
	if calls, _ := read(); calls < 100 {
		t.Errorf("%d system calls to read each page for the second time", calls)
	}
	dropCaches(t, w)
	if calls, _ := read(); calls > 20 {
		t.Errorf("%d system calls to read what is cached by now", calls)
	}

	before := m.counted()
	m.m.checked = 0
	checkRow(t, p, 1, 1)
	if after := m.counted(); before < 100 || after < before {
		t.Errorf("%d pages counted as cached, and a second later %d", before, after)
	}
	m.m.checked = 0
	m.m.faults -= 1000 // as if so many had read from the disk since
	checkRow(t, p, 1, 1)
	if after := m.counted(); after > before/10 {
		t.Errorf("%d of %d pages still count as cached although many weren't", after, before)
	}
	for range 2 {
		dropCaches(t, w)
		if calls, _ := read(); calls < 100 {
			t.Errorf("%d system calls to read each page twice again", calls)
		}
	}
	again := m.counted()
	m.m.checked = 0
	checkRow(t, p, 1, 1)
	if after := m.counted(); again < 100 || after < again {
		t.Errorf("%d pages counted as cached again, and a second later %d", again, after)
	}
	if err := m.Look(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after := m.counted(); after < before {
		t.Errorf("%d pages count as cached after another look, and %d did before", after, before)
	}
}

// dropPages has the system drop what it has cached of the file, as it does when others
// need the memory. It doesn't drop pages that someone uses right then.
func (m *Mapping) dropPages(t testing.TB, f *os.File) {
	t.Helper()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Madvise(unsafe.Slice((*byte)(unsafe.Pointer(m.m.base)), info.Size()), syscall.MADV_DONTNEED); err != nil {
		t.Fatal(err)
	}
	const dontNeed = 4 // POSIX_FADV_DONTNEED
	if _, _, errno := syscall.Syscall6(syscall.SYS_FADVISE64, f.Fd(), 0, 0, dontNeed, 0, 0); errno != 0 {
		t.Fatal(errno)
	}
}

func diskFaults(t testing.TB) int64 {
	t.Helper()
	var r syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &r); err != nil {
		t.Fatal(err)
	}
	return r.Majflt
}

// TestMappingGivesWay: when the system has dropped many pages that count as cached, so that
// faults read from the disk, system calls read them again. Queries that are at work then
// go on, with the right rows.
func TestMappingGivesWay(t *testing.T) {
	t.Setenv("TMPDIR", "/var/tmp") // /tmp can be in memory, where nothing drops the cache
	path, w, p := newDB(t)
	m, failures := mapDB(t, p)
	const last = 30000
	fill(t, w, 1, last, 1)
	checkpoint(t, w)
	f, err := os.OpenFile(path, os.O_RDWR, 0) // never closed either
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil { // or its pages stay in the cache
		t.Fatal(err)
	}
	if err := m.Look(t.Context()); err != nil {
		t.Fatal(err)
	}
	all := NewQuery("SELECT k, v FROM t WHERE k BETWEEN ? AND ? ORDER BY k")
	some := func() (calls int, faults int64) {
		calls, faults = readCalls(t), diskFaults(t)
		for range 200 {
			checkRow(t, p, 1+rand.IntN(last), 1)
		}
		return readCalls(t) - calls, diskFaults(t) - faults
	}
	// off waits until most pages don't count as cached any more: it looks once a second.
	off := func(before int) {
		t.Helper()
		for start := time.Now(); m.counted() > before/2; {
			if time.Since(start) > 5*time.Second {
				t.Fatalf("%d of %d pages still count as cached", m.counted(), before)
			}
			checkRow(t, p, 1, 1)
		}
	}
	before := m.counted()
	m.dropPages(t, f)
	calls, faults := some()
	if faults < 30 {
		t.Skipf("%d faults read from the disk: the file is still cached", faults)
	}
	off(before)
	if err := m.Look(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := m.counted(); n > 2*(int(faults)+calls) {
		t.Errorf("%d faults and %d system calls read %d pages", faults, calls, n)
	}

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var others sync.WaitGroup
	var read atomic.Int64
	for range 4 {
		others.Go(func() {
			for ctx.Err() == nil {
				first := 1 + rand.IntN(last-300)
				r, err := p.Query(t.Context(), all, first, first+299)
				if err != nil {
					t.Error(err)
					return
				}
				k := first
				for ; r.Next(); k++ {
					if got, v := r.Int(), r.String(); got != int64(k) || v != rowOf(k, 1) {
						t.Errorf("row %d is %d, %.30q", k, got, v)
						break
					}
				}
				r.Close()
				if k != first+300 {
					t.Errorf("rows from %d to %d are missing", k, first+299)
					return
				}
				read.Add(300)
			}
		})
	}
	for range 5 {
		if err := m.Look(t.Context()); err != nil {
			t.Fatal(err)
		}
		before := m.counted()
		m.dropPages(t, f)
		some()
		off(before)
	}
	stop()
	others.Wait()

	m.dropPages(t, f)
	if calls, faults := some(); calls < 100 || faults > 20 {
		t.Errorf("%d system calls to read, and %d faults read from the disk", calls, faults)
	}
	if m.failures() != 0 || failures.Load() != 0 {
		t.Errorf("%d failures, %d reported", m.failures(), failures.Load())
	}
	t.Logf("%d rows read beside", read.Load())
}

// TestMappingTooShort: what the file has beyond the mapping's end comes from system calls.
func TestMappingTooShort(t *testing.T) {
	_, w, p := newDB(t)
	m, _ := mapDB(t, p)
	m.m.len = 1 << 16
	fill(t, w, 1, 3000, 1)
	checkpoint(t, w)
	before := readCalls(t)
	for range 3 {
		dropCaches(t, w)
		for k := 1; k <= 3000; k++ {
			checkRow(t, p, k, 1)
		}
	}
	if n := readCalls(t) - before; n < 2700 {
		t.Errorf("%d system calls to read 1000 pages three times", n)
	}
	if n := m.counted(); n > 1<<16/os.Getpagesize() {
		t.Errorf("%d pages count as cached, more than the mapping has", n)
	}
}

// TestReadFrom: connections without the mapping go, also one that is in use then.
func TestReadFrom(t *testing.T) {
	_, _, p := newDB(t)
	busy, err := p.get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	mustQuery(t, p, oneRow, 1).Close()
	m, _ := mapDB(t, p)
	p.put(busy, false)
	if len(p.idle) != 0 {
		t.Errorf("%d connections are left", len(p.idle))
	}
	mustQuery(t, p, oneRow, 1).Close()
	if len(p.idle) != 1 || p.idle[0].m != m {
		t.Error("a new connection doesn't read from the mapping, or is gone")
	}
}

// TestMappingOfLaterFile: when the file was replaced, the connections read the new one.
func TestMappingOfLaterFile(t *testing.T) {
	path, w, p := newDB(t)
	m, _ := mapDB(t, p)
	fill(t, w, 1, 100, 1)
	checkpoint(t, w)
	if err := m.Look(t.Context()); err != nil { // so that it has all pages
		t.Fatal(err)
	}
	checkRow(t, p, 50, 1)

	otherPath, other, _ := newDB(t)
	fill(t, other, 1, 100, 2)
	checkpoint(t, other)
	other.Close()
	w.Close()
	p.ReadFrom(p.mapping) // closes the connections
	os.Remove(path + "-wal")
	os.Remove(path + "-shm")
	if err := os.Rename(otherPath, path); err != nil {
		t.Fatal(err)
	}
	checkRow(t, p, 50, 2)
}

// TestMappingFails: a page that can't be read costs the process nothing. The queries
// return the same as without a mapping, and all is well again when the page is back.
func TestMappingFails(t *testing.T) {
	path, w, p := newDB(t)
	m, failures := mapDB(t, p)
	const last = 3000
	fill(t, w, 1, last, 1)
	checkpoint(t, w)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		dropCaches(t, w)
		for k := 1; k <= last; k++ {
			checkRow(t, p, k, 1)
		}
	}
	plain := NewPool(path)
	t.Cleanup(plain.Close)

	// To cut a file off is a way to have pages that can't be read without a broken disk.
	if err := os.Truncate(path, int64(len(whole)/2)); err != nil {
		t.Fatal(err)
	}
	_, want := plain.Query(t.Context(), oneRow, last)
	_, got := p.Query(t.Context(), oneRow, last)
	if want == nil || got == nil || got.Error() != want.Error() {
		t.Errorf("the error is %v, without a mapping %v", got, want)
	}
	if m.failures() != 1 || failures.Load() != 1 {
		t.Errorf("%d failures, %d reported", m.failures(), failures.Load())
	}
	if _, err := p.Query(t.Context(), oneRow, last-1); err == nil {
		t.Error("no error for another row that is cut off")
	}
	if m.failures() != 1 {
		t.Errorf("%d failures: someone read from the mapping again", m.failures())
	}

	if err := os.WriteFile(path, whole, 0o600); err != nil {
		t.Fatal(err)
	}
	// Without the mapping, and none of the connections from before is of use.
	for range 2 * mappingTries {
		c, err := open(path, p.mapping, 0)
		if err != nil {
			t.Fatal(err)
		}
		c.seen = 0
		p.idle = append(p.idle, c)
	}
	checkRow(t, p, last, 1)
	if m.m.renewed != 0 {
		t.Error("the file was mapped again within a minute")
	}
	m.m.rest = 0
	dropCaches(t, w)
	checkRow(t, p, last, 1)
	if m.m.renewed != 1 {
		t.Error("the file wasn't mapped again after the rest")
	}
	var n [3]int
	for i := range n {
		dropCaches(t, w)
		before := readCalls(t)
		for k := 1; k <= last; k++ {
			checkRow(t, p, k, 1)
		}
		n[i] = readCalls(t) - before
	}
	if n[0] < last/4 || n[2] > 100 {
		t.Errorf("%d system calls to read: each page has to take one at first, or its next failure is one of the mapping, and none in the end", n)
	}
	if m.failures() != 1 || failures.Load() != 1 {
		t.Errorf("%d failures, %d reported", m.failures(), failures.Load())
	}

	// A page that a system call can't read doesn't come from the mapping after that.
	dropCaches(t, w)
	m.m.checked = 0
	m.m.faults -= 1000 // none counts as cached any more
	if err := os.Truncate(path, int64(len(whole)/2)); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := p.Query(t.Context(), oneRow, last); err == nil {
			t.Error("no error for a row that is cut off")
		}
	}
	if m.failures() != 1 {
		t.Errorf("%d failures: someone read from the mapping what no system call could read", m.failures())
	}
}

// TestMappingNeverLies: whatever happens to the file, a query returns the right rows or
// an error. Neither its own empty page nor that of another query passes for a page, not
// even where it stood at a row of that page already.
//
// It notices some mistakes only by luck, so mind the order of steps in three places. on_bus
// counts the failure before it puts the empty page there. open notes the count before it
// opens the connection. And renew looks at replaced before it looks at failed.
func TestMappingNeverLies(t *testing.T) {
	path, w, p := newDB(t)
	m, failures := mapDB(t, p)
	m.m.rest = 0
	const last = 100000 // more than 200 to a page
	mustExec(t, w, "WITH RECURSIVE n(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM n WHERE k < ?) INSERT INTO t SELECT k, 7 * k FROM n", last)
	checkpoint(t, w)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0) // stays open too
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	some := NewQuery("SELECT k, v FROM t WHERE k BETWEEN ? AND ? ORDER BY k")
	const rows = 3000
	var right, wrong, refused atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for ctx.Err() == nil {
				k := 1 + rand.IntN(last-rows)
				r, err := p.Query(t.Context(), some, k, k+rows-1)
				if err != nil {
					refused.Add(1)
					continue
				}
				n := 0
				for r.Next() && r.Int() == int64(k+n) && r.Int() == 7*int64(k+n) {
					n++
				}
				if n == rows {
					right.Add(1)
				} else {
					wrong.Add(1)
				}
				r.Close()
			}
		})
	}
	for ctx.Err() == nil {
		half := int64(len(whole)) / 2 &^ 0xffff // whole pages
		if err := f.Truncate(half); err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt(whole[half:], half); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	wg.Wait()
	t.Logf("%d bytes, %d right, %d refused, %d failures of the mapping, %d reported", len(whole), right.Load(), refused.Load(), m.failures(), failures.Load())
	if wrong.Load() > 0 {
		t.Errorf("%d answers were wrong", wrong.Load())
	}
	if right.Load() == 0 || m.failures() < 10 {
		t.Error("too little happened")
	}
}

// TestLookAtOthersFile: of a file that this process may not write to the system says that
// all is cached, and Look doesn't believe that.
func TestLookAtOthersFile(t *testing.T) {
	f, err := os.Open("/etc/passwd")
	if err != nil || os.Getuid() == 0 {
		t.Skip("no such file here")
	}
	m, err := Map(f, nil)
	if errors.Is(err, syscall.ENOTSUP) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Look(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := m.counted(); n > 0 {
		t.Errorf("%d pages count as cached", n)
	}
}

// TestMapFails: a file that can't be mapped is an error, not the end.
func TestMapFails(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err := Map(r, nil); err == nil {
		t.Error("a pipe was mapped")
	}
}

// TestOthersFaults: a SIGBUS that has nothing to do with a mapping of ours is up to Go's
// runtime, as ever: a panic for Go code that asked for that, a report and the end for C.
func TestOthersFaults(t *testing.T) {
	path, _, p := newDB(t)
	mapDB(t, p)
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, bytes.Repeat([]byte("x"), 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(other)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	mem, err := syscall.Mmap(int(f.Fd()), 0, 1<<20, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(mem)
	if err := os.Truncate(other, 0); err != nil {
		t.Fatal(err)
	}
	func() {
		defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
		defer func() {
			at := uintptr(unsafe.Pointer(&mem[1<<19]))
			if r, ok := recover().(interface{ Addr() uintptr }); !ok || r.Addr() != at {
				t.Errorf("recovered %v, not a fault at %#x", r, at)
			}
		}()
		t.Errorf("read %d", mem[1<<19])
	}()

	if os.Getenv("COCOON_TEST_FAULT") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestOthersFaults$", "-test.v")
		cmd.Env = append(os.Environ(), "COCOON_TEST_FAULT=1")
		out, err := cmd.CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte("SIGBUS")) || !bytes.Contains(out, []byte("signal arrived during cgo execution")) {
			t.Errorf("a fault in C ended with %v and\n%.3000s", err, out)
		}
		return
	}
	// SQLite maps the file itself here, and nobody watches over that.
	w, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	w.SetMaxOpenConns(1)
	fill(t, w, 1, 3000, 1)
	checkpoint(t, w)
	mustExec(t, w, "PRAGMA mmap_size = 100000000")
	var v string
	if err := w.QueryRow("SELECT v FROM t WHERE k = 3").Scan(&v); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 8192); err != nil {
		t.Fatal(err)
	}
	err = w.QueryRow("SELECT v FROM t WHERE k = 2990").Scan(&v)
	t.Fatalf("still alive after %v", err)
}
