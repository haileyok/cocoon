package sqliteread

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var opened struct {
	sync.Mutex
	files []*os.File
}

// openForever opens a file that is never closed, also not by the garbage collector: that
// would drop SQLite's locks, and a mapping needs it.
func openForever(t testing.TB, path string, flags int) *os.File {
	t.Helper()
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		t.Fatal(err)
	}
	opened.Lock()
	defer opened.Unlock()
	opened.files = append(opened.files, f)
	return f
}

// mapDB has p read from a mapping of its file. It returns why the mapping ended, once for
// each time that this was reported.
func mapDB(t testing.TB, p *Pool) (*Mapping, *reasons) {
	t.Helper()
	f := openForever(t, p.path, os.O_RDONLY)
	ends := new(reasons)
	m, err := Map(f, ends.add)
	if errors.Is(err, syscall.ENOTSUP) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	p.ReadFrom(m)
	return m, ends
}

type reasons struct {
	mu  sync.Mutex
	all []error
}

func (r *reasons) add(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all = append(r.all, err)
}

func (r *reasons) check(t testing.TB, want ...error) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Equal(r.all, want) {
		t.Errorf("the mapping ended with %v, want %v", r.all, want)
	}
}

func (m *Mapping) over() bool { return atomic.LoadUint32((*uint32)(&m.m.over)) != 0 }

// giveUp ends m as if the file weren't in memory any more.
func (m *Mapping) giveUp() { atomic.OrUint32((*uint32)(&m.m.over), 1) }

// touch reads a byte of the mapping, as SQLite would.
func (m *Mapping) touch(at int) { touched = *(*byte)(unsafe.Add(unsafe.Pointer(m.m.base), at)) }

var touched byte // or the compiler leaves the read out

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
// and what a VACUUM cuts off is no loss. No page costs a system call.
func TestMapping(t *testing.T) {
	path, w, p := newDB(t)
	m, ends := mapDB(t, p) // the file has two pages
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
	// Without, there are the first page, the root of the table and a leaf.
	if n, of := calls(p), calls(plain); n > 100 || of < 2900 {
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

	if m.over() {
		t.Error("the mapping is over")
	}
	ends.check(t)
}

// longValue is a value of n bytes, none of whose pages is like another one, or like one of
// another version.
func longValue(k, version, n int) []byte {
	b := make([]byte, n)
	for i := 0; i+8 <= n; i += 8 {
		binary.LittleEndian.PutUint64(b[i:], uint64(k)<<48|uint64(version)<<32|uint64(i))
	}
	return b
}

// TestMappingLongValues: SQLite reads what doesn't fit into one page past its cache. That
// comes from the mapping, too, and it is as right from there as from the WAL.
func TestMappingLongValues(t *testing.T) {
	path, w, p := newDB(t)
	m, ends := mapDB(t, p)
	sizes := []int{0, 1, 4000, 4092, 4096, 4097, 8184, 65535, 65536, 500000, 3 << 20}
	write := func(version int) {
		t.Helper()
		for i, n := range sizes {
			mustExec(t, w, "INSERT OR REPLACE INTO t VALUES (?, ?)", i+1, longValue(i+1, version, n))
		}
	}
	check := func(p *Pool, version int) (calls int) {
		t.Helper()
		counting := readCalls(t)
		before := readCalls(t)
		for i, n := range sizes {
			r := mustQuery(t, p, oneRow, i+1)
			if !r.Next() || !bytes.Equal(r.Bytes(), longValue(i+1, version, n)) {
				t.Errorf("version %d of the value of %d bytes is wrong", version, n)
			}
			r.Close()
		}
		return readCalls(t) - before - (before - counting)
	}
	plain := NewPool(path)
	t.Cleanup(plain.Close)
	for version := 1; version <= 4; version++ {
		write(version)
		check(p, version) // from the WAL
		checkpoint(t, w)
		pages := 0
		for _, n := range sizes {
			pages += n / 4096
		}
		if n, of := check(p, version), check(plain, version); n > 20 || of < pages {
			t.Errorf("%d pages took %d system calls to read, and without a mapping %d", pages, n, of)
		}
	}
	mustExec(t, w, "DELETE FROM t WHERE k > 9")
	mustExec(t, w, "VACUUM")
	checkpoint(t, w)
	sizes = sizes[:9]
	check(p, 4)
	if m.over() {
		t.Error("the mapping is over")
	}
	m.giveUp()
	check(p, 4)
	ends.check(t, ErrNotInMemory)
}

// onDisk opens the file at path, which must be on a disk, once more, with nothing of it
// waiting to be written: the system can drop its pages then.
func onDisk(t testing.TB, path string) *os.File {
	t.Helper()
	f := openForever(t, path, os.O_RDWR)
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	return f
}

func advise(t testing.TB, f *os.File, advice int) {
	t.Helper()
	if err := unix.Fadvise(int(f.Fd()), 0, 0, advice); err != nil {
		t.Fatal(err)
	}
}

// TestMapNeedsTheFile: a file is only mapped if all of it is in memory, but for a page in
// a thousand.
func TestMapNeedsTheFile(t *testing.T) {
	t.Setenv("TMPDIR", "/var/tmp") // /tmp can be in memory, where nothing drops the cache
	path, w, p := newDB(t)
	mapDB(t, p) // or skip
	fill(t, w, 1, 30000, 1)
	checkpoint(t, w)
	f := onDisk(t, path)
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	page := int64(os.Getpagesize())
	pages := info.Size() / page
	advise(t, f, unix.FADV_RANDOM) // or the system reads more than it is asked for
	for _, c := range []struct {
		name    string
		missing func(page int64) bool
		mapped  bool
	}{
		{"all", func(int64) bool { return false }, true},
		{"nothing", func(int64) bool { return true }, false},
		{"not the last page", func(i int64) bool { return i == pages-1 }, true},
		{"not one in 700", func(i int64) bool { return i%700 == 5 }, false},
		{"not one in 1,500", func(i int64) bool { return i%1500 == 5 }, true},
		{"not one part", func(i int64) bool { return i/100 == 30 }, false},
		{"not the last 20", func(i int64) bool { return i >= pages-20 }, false},
	} {
		advise(t, f, unix.FADV_DONTNEED)
		for i := range pages {
			if c.missing(i) {
				continue
			}
			if _, err := f.ReadAt(make([]byte, page), i*page); err != nil {
				t.Fatal(err)
			}
		}
		m, err := Map(f, nil)
		if c.mapped != (err == nil) || err != nil && err != ErrNotInMemory || (m == nil) != (err != nil) {
			t.Errorf("%s of %d pages in memory: %v", c.name, pages, err)
		}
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
	advise(t, f, unix.FADV_DONTNEED)
}

func diskFaults(t testing.TB) int64 {
	t.Helper()
	var r syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &r); err != nil {
		t.Fatal(err)
	}
	return int64(r.Majflt)
}

// TestMapLargeFile: it's soon clear that a file isn't in memory if most of it isn't, however
// large it is. The server asks again and again.
func TestMapLargeFile(t *testing.T) {
	_, _, p := newDB(t)
	mapDB(t, p) // or skip
	f, err := os.Create(filepath.Join(t.TempDir(), "large"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(1 << 40); err != nil {
		t.Skip(err)
	}
	busy := func() time.Duration {
		var r syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &r); err != nil {
			t.Fatal(err)
		}
		return time.Duration(r.Utime.Nano() + r.Stime.Nano())
	}
	before := busy()
	if _, err := Map(f, nil); err != ErrNotInMemory {
		t.Errorf("mapping an empty file of 1 TB returned %v", err)
	}
	if took := busy() - before; took > time.Second {
		t.Errorf("it took %v of the CPU", took)
	}
}

// TestMappingCountsAsUse: the system mustn't be told how the mapping is read (MADV_RANDOM,
// MADV_SEQUENTIAL). It then ignores that a page was used through it, and when memory is
// short, it drops the pages that every query needs before any others.
func TestMappingCountsAsUse(t *testing.T) {
	_, _, p := newDB(t)
	m, _ := mapDB(t, p)
	b, err := os.ReadFile("/proc/self/smaps")
	if err != nil {
		t.Skip(err)
	}
	_, ours, found := strings.Cut(string(b), fmt.Sprintf("\n%x-", uintptr(unsafe.Pointer(m.m.base))))
	_, flags, listed := strings.Cut(ours, "VmFlags:")
	if !found || !listed {
		t.Skip("smaps doesn't have the mapping's flags")
	}
	flags, _, _ = strings.Cut(flags, "\n")
	for _, f := range strings.Fields(flags) {
		if f == "rr" || f == "sr" {
			t.Errorf("the mapping's flags are%s", flags)
		}
	}
}

// TestMappingGivesWay: when the system has dropped much of the file, so that faults read
// from the disk for more than a moment, the mapping is over. Queries that are at work then
// go on, with the right rows, and later ones read with system calls. Faults alone change
// nothing, and neither do missing parts that nobody needs.
func TestMappingGivesWay(t *testing.T) {
	t.Setenv("TMPDIR", "/var/tmp") // /tmp can be in memory, where nothing drops the cache
	path, w, p := newDB(t)
	mapDB(t, p) // or skip
	const last = 30000
	fill(t, w, 1, last, 1)
	checkpoint(t, w)
	f := onDisk(t, path)
	some := func() (calls int, faults int64) {
		calls, faults = readCalls(t), diskFaults(t)
		for range 200 {
			checkRow(t, p, 1+rand.IntN(last), 1)
		}
		return readCalls(t) - calls, diskFaults(t) - faults
	}
	// wait reads until a second has passed, and the mapping is over if that's what it does.
	wait := func(m *Mapping) {
		t.Helper()
		for start := time.Now(); !m.over() && time.Since(start) < 2500*time.Millisecond; {
			checkRow(t, p, 1, 1)
		}
	}

	m, ends := mapDB(t, p)
	othersFaults := func() { atomic.AddInt64((*int64)(&m.m.faults), -1000) } // as if so many had read from the disk
	othersFaults()
	wait(m)
	if m.over() {
		t.Error("the mapping is over because of others' faults")
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Fadvise(int(f.Fd()), info.Size()/2, info.Size()/20, unix.FADV_DONTNEED); err != nil {
		t.Fatal(err)
	}
	wait(m)
	if m.over() {
		t.Error("the mapping is over because of a part of the file that nobody needs")
	}
	othersFaults()
	wait(m)
	if m.over() {
		t.Error("the mapping is over because of one second with faults")
	}
	ends.check(t)
	for start := time.Now(); !m.over() && time.Since(start) < 5*time.Second; {
		othersFaults()
		checkRow(t, p, 1, 1)
	}
	ends.check(t, ErrNotInMemory)

	ctx, stop := context.WithCancel(t.Context())
	var others sync.WaitGroup
	defer others.Wait()
	defer stop()
	all := NewQuery("SELECT k, v FROM t WHERE k BETWEEN ? AND ? ORDER BY k")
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
	for range 4 {
		if _, err := io.Copy(io.Discard, io.NewSectionReader(f, 0, 1<<40)); err != nil { // all in memory again
			t.Fatal(err)
		}
		m, ends := mapDB(t, p)
		m.dropPages(t, f)
		if _, faults := some(); faults < 30 {
			t.Logf("%d faults read from the disk: others were faster", faults)
		}
		for start := time.Now(); !m.over(); m.dropPages(t, f) {
			if time.Since(start) > 5*time.Second {
				t.Fatal("the mapping isn't over")
			}
			some()
		}
		if calls, faults := some(); faults > 20 {
			t.Errorf("%d system calls to read, and %d faults read from the disk", calls, faults)
		}
		if m.failed() {
			t.Error("a page couldn't be read")
		}
		ends.check(t, ErrNotInMemory)
	}
	stop()
	others.Wait()
	t.Logf("%d rows read beside", read.Load())
}

// TestMappingAgain: a mapping that is over because the file wasn't in memory comes back
// when all of it is, for connections that are open too. It says each time that it's over.
func TestMappingAgain(t *testing.T) {
	t.Setenv("TMPDIR", "/var/tmp") // /tmp can be in memory, where nothing drops the cache
	path, w, p := newDB(t)
	mapDB(t, p) // or skip
	const last = 30000
	fill(t, w, 1, last, 1)
	checkpoint(t, w)
	f := onDisk(t, path)
	m, ends := mapDB(t, p)
	all := NewQuery("SELECT count(v) FROM t")
	calls := func() int {
		t.Helper()
		dropCaches(t, w)
		before := readCalls(t)
		mustQuery(t, p, all).Close()
		return readCalls(t) - before
	}
	if n := calls(); n > last/60 {
		t.Fatalf("%d system calls to read the file through the mapping", n)
	}
	var want []error
	for range 3 {
		if err := m.Again(); err != nil {
			t.Errorf("Again before it was over: %v", err)
		}
		for start := time.Now(); !m.over(); m.dropPages(t, f) {
			if time.Since(start) > 10*time.Second {
				t.Fatal("the mapping isn't over")
			}
			for range 200 {
				checkRow(t, p, 1+rand.IntN(last), 1)
			}
		}
		want = append(want, ErrNotInMemory)
		ends.check(t, want...)
		m.dropPages(t, f)
		if err := m.Again(); err != ErrNotInMemory || !m.over() {
			t.Errorf("without the file in memory Again returned %v, and over is %v", err, m.over())
		}
		if n := calls(); n < last/6 {
			t.Errorf("only %d system calls to read the file without the mapping", n)
		}
		ends.check(t, want...)
		if _, err := io.Copy(io.Discard, io.NewSectionReader(f, 0, 1<<40)); err != nil {
			t.Fatal(err)
		}
		if err := m.Again(); err != nil {
			t.Fatalf("with the file in memory Again returned %v", err)
		}
		if n := calls(); n > last/60 {
			t.Errorf("%d system calls to read the file through the mapping again", n)
		}
	}
	ends.check(t, want...)
}

// TestMappingAgainNotAfterFailure: once a page couldn't be read, the mapping has an empty
// one there, so it never comes back, even if it was given up for another reason before.
func TestMappingAgainNotAfterFailure(t *testing.T) {
	t.Setenv("TMPDIR", "/var/tmp")
	for _, before := range []bool{false, true} {
		path, w, p := newDB(t)
		m, _ := mapDB(t, p)
		fill(t, w, 1, 3000, 1)
		checkpoint(t, w)
		whole, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		st, err := p.Stream(t.Context(), NewQuery("SELECT v FROM t"))
		if err != nil {
			t.Fatal(err)
		}
		st.Next(100) // of the mapping, which the rest of this page comes from as well
		if before {
			m.giveUp()
		}
		if err := os.Truncate(path, 4096); err != nil {
			t.Fatal(err)
		}
		m.touch(1 << 20)
		if !m.failed() {
			t.Fatal("no failure")
		}
		st.Close()
		if err := os.WriteFile(path, whole, 0o600); err != nil { // in place: the same file is whole again, and in memory
			t.Fatal(err)
		}
		if err := m.Again(); err != ErrPage || !m.over() {
			t.Errorf("Again after a failure returned %v, and over is %v", err, m.over())
		}
		m.dropPages(t, onDisk(t, path))
		if err := m.Again(); err != ErrPage {
			t.Errorf("Again after a failure returned %v without the file in memory", err)
		}
	}
}

// TestMappingComesAndGoes: a statement sees one version of all rows, even if each of its
// pages comes from the mapping or from a system call as it happens, and others write and
// checkpoint meanwhile.
func TestMappingComesAndGoes(t *testing.T) {
	path, w, p := newDB(t)
	m, _ := mapDB(t, p)
	const last = 1500
	fill(t, w, 1, last, 1)
	checkpoint(t, w)
	version := 1
	write := func() {
		t.Helper()
		version++
		fill(t, w, 1, last, version)
		mustExec(t, w, "PRAGMA wal_checkpoint(PASSIVE)")
	}
	all := NewQuery("SELECT k, v FROM t ORDER BY k")
	streams := NewStreamPool(path, 1)
	t.Cleanup(streams.Close)
	streams.ReadFrom(m)
	for range 5 { // step by step
		checkpoint(t, w) // so that the pages come from the file
		at := version
		st, err := streams.Stream(t.Context(), all)
		if err != nil {
			t.Fatal(err)
		}
		k := 0
		for step := 0; ; step++ {
			r := st.Next(50)
			if r == nil {
				break
			}
			for r.Next() {
				if k++; r.Int() != int64(k) || r.String() != rowOf(k, at) {
					t.Fatalf("row %d isn't of version %d", k, at)
				}
			}
			switch step % 4 {
			case 0:
				m.giveUp()
			case 1, 3:
				write()
			case 2:
				if err := m.Again(); err != nil {
					t.Fatal(err)
				}
			}
		}
		if st.Err() != nil || k != last {
			t.Fatalf("%d rows, %v", k, st.Err())
		}
		st.Close()
		if err := m.Again(); err != nil {
			t.Fatal(err)
		}
	}

	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second) // all at once
	defer stop()
	var wg sync.WaitGroup
	var lists, changes atomic.Int64
	for range 4 {
		wg.Go(func() {
			for ctx.Err() == nil {
				r, err := p.Query(t.Context(), all)
				if err != nil {
					t.Error(err)
					return
				}
				k, first := 0, ""
				for r.Next() {
					k++
					num, v := r.Int(), r.String()
					if k == 1 {
						first = v[9:15]
					}
					if num != int64(k) || v[9:15] != first {
						t.Errorf("row %d is of version %s, the first of %s", k, v[9:15], first)
						break
					}
				}
				r.Close()
				if k != last {
					t.Errorf("%d rows", k)
				}
				lists.Add(1)
			}
		})
	}
	wg.Go(func() {
		for ctx.Err() == nil {
			m.giveUp()
			time.Sleep(50 * time.Microsecond)
			if err := m.Again(); err != nil {
				t.Error(err)
				return
			}
			changes.Add(1)
			time.Sleep(50 * time.Microsecond)
		}
	})
	for ctx.Err() == nil {
		write()
	}
	wg.Wait()
	t.Logf("%d lists, %d versions, gone and back %d times", lists.Load(), version, changes.Load())
	if lists.Load() < 20 || changes.Load() < 100 {
		t.Error("too little happened")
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
	for range 3 {
		dropCaches(t, w)
		for k := 1; k <= 3000; k++ {
			checkRow(t, p, k, 1)
		}
	}
	if n := readCalls(t) - before; n < 2700 {
		t.Errorf("%d system calls to read 1000 pages three times", n)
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
// return the same as without a mapping, and the mapping is over.
func TestMappingFails(t *testing.T) {
	path, w, p := newDB(t)
	m, ends := mapDB(t, p)
	const last = 3000
	fill(t, w, 1, last, 1)
	checkpoint(t, w)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	checkRow(t, p, last, 1)
	dropCaches(t, w)
	plain := NewPool(path)
	t.Cleanup(plain.Close)
	all := NewQuery("SELECT v FROM t WHERE k > 0 ORDER BY k")
	stream, err := p.Stream(t.Context(), all)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	n := 0
	next := func() bool {
		t.Helper()
		rows := stream.Next(100)
		for rows != nil && rows.Next() {
			if n++; rows.String() != rowOf(n, 1) {
				t.Fatalf("row %d of the stream is wrong", n)
			}
		}
		return rows != nil
	}
	if !next() {
		t.Fatal(stream.Err())
	}
	given := n

	// To cut a file off is a way to have pages that can't be read without a broken disk.
	if err := os.Truncate(path, int64(len(whole)/2)); err != nil {
		t.Fatal(err)
	}
	_, want := plain.Query(t.Context(), oneRow, last)
	_, got := p.Query(t.Context(), oneRow, last)
	if want == nil || got == nil || got.Error() != want.Error() {
		t.Errorf("the error is %v, without a mapping %v", got, want)
	}
	if !m.over() || !m.failed() {
		t.Errorf("the mapping is over: %v, a page couldn't be read: %v", m.over(), m.failed())
	}
	if next() || stream.Err() != ErrPage || n != given {
		t.Errorf("the stream has given %d rows, and then the error %v", n, stream.Err())
	}
	if _, err := p.Query(t.Context(), oneRow, last-1); err == nil {
		t.Error("no error for another row that is cut off")
	}
	ends.check(t, ErrPage)

	if err := os.WriteFile(path, whole, 0o600); err != nil {
		t.Fatal(err)
	}
	// None of the connections from before is of use.
	for range 5 {
		c, err := open(path, p.mapping, 0)
		if err != nil {
			t.Fatal(err)
		}
		if !c.late {
			t.Error("a new connection counts as one from before")
		}
		c.late = false
		p.idle = append(p.idle, c)
	}
	checkRow(t, p, last, 1)
	if len(p.idle) != 1 || !p.idle[0].late {
		t.Errorf("%d connections are left", len(p.idle))
	}
	dropCaches(t, w)
	before := readCalls(t)
	for k := 1; k <= last; k++ {
		checkRow(t, p, k, 1)
	}
	if n := readCalls(t) - before; n < last/4 {
		t.Errorf("%d system calls to read %d rows", n, last)
	}
	ends.check(t, ErrPage)
}

// TestStreamEndsMapping: a stream alone notices that a page can't be read, and reports it.
func TestStreamEndsMapping(t *testing.T) {
	path, w, p := newDB(t)
	_, ends := mapDB(t, p)
	fill(t, w, 1, 3000, 1)
	checkpoint(t, w)
	st, err := p.Stream(t.Context(), NewQuery("SELECT v FROM t"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := os.Truncate(path, 1<<20); err != nil {
		t.Fatal(err)
	}
	for st.Next(100) != nil {
	}
	if st.Err() != ErrPage {
		t.Errorf("the error is %v", st.Err())
	}
	ends.check(t, ErrPage)
}

// TestMappingNeverLies: whatever happens to the file, a query returns the right rows or
// an error. Neither its own empty page nor that of another query passes for a page, not
// even where it stood at a row of that page already.
//
// It notices some mistakes only by luck, so mind the order of steps in two places. on_bus
// ends the mapping, then notes the failure, and then puts the empty page there. And open
// asks for the failure before it opens the connection. The same goes for a page that can't
// be read just when cocoon_map_again takes the mapping back.
func TestMappingNeverLies(t *testing.T) {
	path, w, p := newDB(t)
	mapDB(t, p) // or skip
	// These are copied out of the mapping. Half of them come behind the rows in the file.
	const longs, size = 8, 100000
	mustExec(t, w, "CREATE TABLE long (k INTEGER PRIMARY KEY, v BLOB)")
	addLong := func(first, last int) {
		for k := first; k <= last; k++ {
			mustExec(t, w, "INSERT INTO long VALUES (?, ?)", k, longValue(k, 1, size))
		}
	}
	addLong(1, longs/2)
	const last = 100000 // more than 200 to a page
	mustExec(t, w, "WITH RECURSIVE n(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM n WHERE k < ?) INSERT INTO t SELECT k, 7 * k FROM n", last)
	addLong(longs/2+1, longs)
	checkpoint(t, w)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f := openForever(t, path, os.O_RDWR)
	// It goes on for two seconds, and then until enough has happened: a busy
	// machine with few cores needs longer.
	start := time.Now()
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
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
	long := NewQuery("SELECT v FROM long WHERE k = ?")
	var rightLongs, refusedLongs atomic.Int64
	for range 4 {
		wg.Go(func() {
			for ctx.Err() == nil {
				k := 1 + rand.IntN(longs)
				r, err := p.Query(t.Context(), long, k)
				if err != nil {
					refusedLongs.Add(1)
					continue
				}
				if r.Next() && bytes.Equal(r.Bytes(), longValue(k, 1, size)) {
					rightLongs.Add(1)
				} else {
					wrong.Add(1)
				}
				r.Close()
			}
		})
	}
	streams := NewStreamPool(path, 4)
	t.Cleanup(streams.Close)
	var ended, broken atomic.Int64 // streams
	all := NewQuery("SELECT k, v FROM t WHERE k >= ? ORDER BY k")
	for range 4 {
		wg.Go(func() {
			for ctx.Err() == nil {
				first := last - 20*rows + rand.IntN(rows)
				st, err := streams.Stream(t.Context(), all, first)
				if err != nil {
					refused.Add(1)
					continue
				}
				k := first
				for r := st.Next(1000); r != nil; r = st.Next(1000) {
					for ; r.Next(); k++ {
						if r.Int() != int64(k) || r.Int() != 7*int64(k) {
							wrong.Add(1)
						}
					}
				}
				if st.Err() != nil {
					broken.Add(1)
				} else if k != last+1 {
					wrong.Add(1)
				} else {
					ended.Add(1)
				}
				st.Close()
			}
		})
	}
	var now atomic.Pointer[Mapping]
	var back atomic.Int64
	wg.Go(func() { // it also goes and comes back while pages can't be read
		for ctx.Err() == nil {
			if m := now.Load(); m != nil {
				m.giveUp()
				if m.Again() == nil {
					back.Add(1)
				}
			}
			time.Sleep(20 * time.Microsecond)
		}
	})
	var m *Mapping
	mappings, failed := 0, 0
	enough := func() bool {
		return right.Load() > 0 && rightLongs.Load() > 0 && refusedLongs.Load() > 0 && ended.Load() > 0 && broken.Load() > 0 && failed >= 10 && back.Load() >= 100
	}
	for ctx.Err() == nil {
		if time.Since(start) > 2*time.Second && enough() {
			stop()
			break
		}
		if m == nil || m.failed() {
			if m != nil {
				failed++
			}
			m, _ = mapDB(t, p)
			streams.ReadFrom(m)
			now.Store(m)
			mappings++
			time.Sleep(time.Millisecond) // for queries that read from it
		}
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
	t.Logf("%d long values right, %d refused", rightLongs.Load(), refusedLongs.Load())
	t.Logf("%d bytes, %d right, %d refused, %d streams whole, %d broken off, %d of %d mappings failed, back %d times", len(whole), right.Load(), refused.Load(), ended.Load(), broken.Load(), failed, mappings, back.Load())
	if wrong.Load() > 0 {
		t.Errorf("%d answers were wrong", wrong.Load())
	}
	if !enough() {
		t.Errorf("too little happened in %s", time.Since(start).Round(time.Millisecond))
	}
}

// TestMapOthersFile: of a file that this process may not write to the system says that
// all is in memory, and Map doesn't believe that.
func TestMapOthersFile(t *testing.T) {
	f, err := os.Open("/etc/passwd")
	if err != nil || os.Getuid() == 0 {
		t.Skip("no such file here")
	}
	if _, err := Map(f, nil); err == nil || errors.Is(err, ErrNotInMemory) {
		t.Errorf("the error is %v", err)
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
