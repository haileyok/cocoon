package sqliteread

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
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
// and what a VACUUM cuts off is no loss. No page costs a system call.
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

// TestMappingTooShort: what the file has beyond the mapping's end comes from system calls.
func TestMappingTooShort(t *testing.T) {
	_, w, p := newDB(t)
	m, _ := mapDB(t, p)
	m.m.len = 1 << 16
	fill(t, w, 1, 3000, 1)
	checkpoint(t, w)
	before := readCalls(t)
	for k := 1; k <= 3000; k++ {
		checkRow(t, p, k, 1)
	}
	if n := readCalls(t) - before; n < 900 {
		t.Errorf("%d system calls to read 1000 pages", n)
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
	mapDB(t, p)
	fill(t, w, 1, 100, 1)
	checkpoint(t, w)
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
	checkRow(t, p, last, 1)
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
	mustExec(t, w, "INSERT INTO t VALUES (0, '')") // or SQLite has the pages
	checkRow(t, p, last, 1)
	if m.m.renewed != 1 {
		t.Error("the file wasn't mapped again after the rest")
	}
	before := readCalls(t)
	for k := 1; k <= last; k++ {
		checkRow(t, p, k, 1)
	}
	if n := readCalls(t) - before; n > 100 {
		t.Errorf("%d system calls to read: the mapping isn't in use again", n)
	}
	if m.failures() != 1 || failures.Load() != 1 {
		t.Errorf("%d failures, %d reported", m.failures(), failures.Load())
	}
}

// TestMappingNeverLies: whatever happens to the file, a query returns the right rows or
// an error. Neither its own empty page nor that of another query passes for a page, not
// even where it stood at a row of that page already.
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
