package sqliteread

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
)

// newDB returns a database file in WAL mode, the connection that writes it, and
// a pool that reads it.
func newDB(t testing.TB) (path string, w *sql.DB, p *Pool) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "x.db")
	w, err := sql.Open("sqlite3", "file:"+path+"?_journal_mode=WAL&_busy_timeout=10000&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	w.SetMaxOpenConns(1)
	t.Cleanup(func() { w.Close() })
	mustExec(t, w, "CREATE TABLE t (k INTEGER PRIMARY KEY, v)")
	p = NewPool(path)
	t.Cleanup(p.Close)
	return path, w, p
}

func mustExec(t testing.TB, w *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := w.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

func mustQuery(t testing.TB, p *Pool, q *Query, args ...any) *Rows {
	t.Helper()
	r, err := p.Query(t.Context(), q, args...)
	if err != nil {
		t.Fatalf("%s: %v", q.SQL(), err)
	}
	return r
}

func TestValues(t *testing.T) {
	_, w, p := newDB(t)
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
	values := []any{
		nil, int64(0), int64(-1), int64(1) << 62, 1.5, "", "text", "with a \x00 in it", "ünï", string(big),
		[]byte{}, []byte{0}, []byte("blob \x00\xff"), big,
	}
	byKey := NewQuery("SELECT v, typeof(v), k FROM t WHERE k = ?")
	byValue := NewQuery("SELECT count(*) FROM t WHERE v IS ?")
	for i, v := range values {
		mustExec(t, w, "INSERT INTO t VALUES (?, ?)", i, v)
		r := mustQuery(t, p, byKey, i)
		if r.Len() != 1 || !r.Next() {
			t.Fatalf("%d: no row", i)
		}
		got := r.Bytes()
		kind := r.String()
		if k := r.Int(); k != int64(i) {
			t.Errorf("%d: key %d", i, k)
		}
		if r.Next() {
			t.Errorf("%d: a second row", i)
		}
		var want []byte
		switch v := v.(type) {
		case nil:
			if got != nil || kind != "null" {
				t.Errorf("NULL came back as %q, a %s", got, kind)
			}
		case string:
			want = []byte(v)
		case []byte:
			want = v
		default:
			want = fmt.Append(nil, v)
		}
		if v != nil && (got == nil || !bytes.Equal(got, want)) {
			t.Errorf("%d: got %.40q, a %s, want %.40q", i, got, kind, want)
		}
		r.Close()

		// The same value as an argument. -1 is stored once more as a key.
		r = mustQuery(t, p, byValue, v)
		if r.Next(); r.Int() != 1 {
			t.Errorf("%d: the argument doesn't match what the driver stored", i)
		}
		r.Close()
	}
}

// TestTimes compares with what the driver makes of a column declared as a time.
func TestJoin(t *testing.T) {
	_, _, p := newDB(t)
	for _, c := range []struct {
		sql, value string
		last       int64
		all        bool
	}{
		{"SELECT 1, 2 WHERE 0", "", 0, true},
		{"VALUES (3, x'616263')", "abc", 3, true},
		{"VALUES (3, x'616263'), (4, ''), (6, 'd'), (-9, 'ef')", "abcdef", -9, true},
		{"VALUES (NULL, NULL)", "", 0, false},
		{"VALUES (3, 'abc'), (5, 'd'), (NULL, NULL)", "abcd", 5, false},
		{"VALUES (3, NULL), (5, 'd')", "d", 5, true},
	} {
		r := mustQuery(t, p, NewQuery(c.sql))
		value, last, all := r.Join()
		if string(value) != c.value || last != c.last || all != c.all {
			t.Errorf("%s: %q, %d, %v", c.sql, value, last, all)
		}
		if cap(value) != len(value) {
			t.Errorf("%s: an append would write over the rest of the buffer", c.sql)
		}
		r.Close()
	}
}

func TestTimes(t *testing.T) {
	_, w, p := newDB(t)
	mustExec(t, w, "CREATE TABLE times (k INTEGER PRIMARY KEY, v DATETIME)")
	q := NewQuery("SELECT v, v, k FROM times WHERE k = ?")
	for i, v := range []any{
		nil, time.Date(2026, 12, 17, 1, 2, 3, 456789000, time.UTC), time.Date(2026, 12, 17, 1, 2, 3, 0, time.FixedZone("", 3600)), time.Time{},
		"2026-12-17 01:02:03", "2026-12-17T01:02:03.5Z", "2026-12-17T01:02", "2026-12-17", "no time", "", int64(0), int64(1797500000), int64(1797500000123), int64(-5),
	} {
		mustExec(t, w, "INSERT INTO times VALUES (?, ?)", i, v)
		var want sql.NullTime
		if err := w.QueryRow("SELECT v FROM times WHERE k = ?", i).Scan(&want); err != nil {
			t.Fatal(err)
		}
		r := mustQuery(t, p, q, i)
		r.Next()
		got, ptr, k := r.Time(), r.TimePtr(), r.Int()
		if got.Format(time.RFC3339Nano) != want.Time.Format(time.RFC3339Nano) || (ptr != nil) != want.Valid || ptr != nil && !ptr.Equal(got) || k != int64(i) {
			t.Errorf("%v: got %v and %v, want %v", v, got, ptr, want)
		}
		r.Close()
	}
	b := NewBuilder()
	now := time.Now()
	if err := b.Add([]any{now, now.UTC(), nil}); err != nil {
		t.Fatal(err)
	}
	r := b.Rows()
	r.Next()
	if x, y, z := r.Time(), r.Time(), r.TimePtr(); !x.Equal(now) || !y.Equal(now) || y.Location() != time.UTC || z != nil {
		t.Errorf("by way of a Builder: %v %v %v, want %v", x, y, z, now)
	}
}

func TestNumbers(t *testing.T) {
	_, _, p := newDB(t)
	r := mustQuery(t, p, NewQuery("SELECT NULL, 0, 7, 2.0, '12', 'x', NULL, 'p'"))
	defer r.Close()
	r.Next()
	if a, b, c, d := r.Bool(), r.Bool(), r.Bool(), r.Int(); a || b || !c || d != 2 {
		t.Error(a, b, c, d)
	}
	if a, b := r.Int(), r.Int(); a != 12 || b != 0 {
		t.Error(a, b)
	}
	if a, b := r.StringPtr(), r.StringPtr(); a != nil || b == nil || *b != "p" {
		t.Error(a, b)
	}
	r.Rewind()
	if !r.Next() {
		t.Fatal("no row after Rewind")
	}
	if r.Skip(4); r.String() != "12" {
		t.Error("Skip went wrong")
	}
}

// TestGrow reads answers of all sizes around those at which the buffer grows.
func TestGrow(t *testing.T) {
	_, w, p := newDB(t)
	mustExec(t, w, "INSERT INTO t WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 3000) SELECT i, zeroblob(i % 97) FROM n")
	q := NewQuery("SELECT k, v, 'x' FROM t WHERE k <= ? ORDER BY k")
	for _, n := range []int{0, 1, 2, 150, 290, 300, 310, 1100, 1200, 1300, 3000} {
		r := mustQuery(t, p, q, n)
		i := 0
		for r.Next() {
			i++
			if k, v, x := r.Int(), r.Bytes(), r.String(); k != int64(i) || len(v) != i%97 || x != "x" {
				t.Fatalf("of %d: row %d is %d, %d bytes, %q", n, i, k, len(v), x)
			}
		}
		if i != n || r.Len() != n {
			t.Errorf("%d rows, Len %d, want %d", i, r.Len(), n)
		}
		r.Close()
	}
}

func TestTooLarge(t *testing.T) {
	_, w, p := newDB(t)
	q := NewQuery("SELECT zeroblob(1000000) FROM t")
	mustExec(t, w, "INSERT INTO t WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 130) SELECT i, 1 FROM n")
	r := mustQuery(t, p, q)
	if r.Len() != 130 {
		t.Fatalf("%d rows of 1 MB", r.Len())
	}
	r.Close()
	mustExec(t, w, "INSERT INTO t SELECT k + 200, v FROM t")
	if _, err := p.Query(t.Context(), q); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("260 MB: %v", err)
	}
	checkNoReader(t, w)
	mustQuery(t, p, NewQuery("SELECT 1")).Close()
}

// streamed reads all of q's rows in pieces of up to most, and returns them and the sizes of
// the pieces.
func streamed(t *testing.T, p *Pool, q *Query, most int, args ...any) (rows, pieces []int) {
	t.Helper()
	s, err := p.Stream(t.Context(), q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for r := s.Next(most); r != nil; r = s.Next(most) {
		if r.Len() == 0 || r.Len() > most {
			t.Fatalf("a piece of %d rows, up to %d wanted", r.Len(), most)
		}
		size := 0
		for r.Next() {
			k, v := r.Int(), r.Bytes()
			if int(k) != len(rows)+1 || r.String() != "x" {
				t.Fatalf("row %d after %d", k, len(rows))
			}
			for i, b := range v {
				if b != byte(int(k)+i) {
					t.Fatalf("row %d is another one", k)
				}
			}
			rows, size = append(rows, len(v)), size+len(v)
		}
		if size > keepBuffer && r.Len() > 1 {
			t.Errorf("%d rows of together %d bytes in one piece", r.Len(), size)
		}
		pieces = append(pieces, r.Len())
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	if s.Next(most) != nil {
		t.Error("a row after the last one")
	}
	return rows, pieces
}

// A stream has the rows of its query, whatever fits in a piece.
func TestStream(t *testing.T) {
	_, w, _ := newDB(t)
	p := NewStreamPool(pathOf(t, w), 2)
	t.Cleanup(p.Close)
	q := NewQuery("SELECT k, v, 'x' FROM t WHERE k <= ? ORDER BY k")
	rng := rand.New(rand.NewPCG(1, 2))
	for round := range 60 {
		mustExec(t, w, "DELETE FROM t")
		var want []int
		around := []int{0, 100, 16 << 10, streamBuffer, keepBuffer}[round%5]
		for k := 1; k <= rng.IntN(60); k++ {
			n := rng.IntN(300)
			if rng.IntN(4) == 0 {
				n = max(0, around-30+rng.IntN(60))
			}
			v := make([]byte, n)
			for i := range v {
				v[i] = byte(k + i)
			}
			mustExec(t, w, "INSERT INTO t VALUES (?, ?)", k, v)
			want = append(want, n)
		}
		most := 1 + rng.IntN(20)
		if got, pieces := streamed(t, p, q, most, 1000); !slices.Equal(got, want) {
			t.Fatalf("up to %d rows at once: %v, want %v; pieces %v", most, got, want, pieces)
		}
		checkNoReader(t, w)
		mustExec(t, w, "DELETE FROM t")
	}
}

func pathOf(t *testing.T, w *sql.DB) (path string) {
	t.Helper()
	if err := w.QueryRow("SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&path); err != nil {
		t.Fatal(err)
	}
	return path
}

// All pieces are from the same commit, and none is read before it's asked for.
func TestStreamIsOneSnapshot(t *testing.T) {
	_, w, _ := newDB(t)
	p := NewStreamPool(pathOf(t, w), 2)
	t.Cleanup(p.Close)
	mustExec(t, w, "INSERT INTO t WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 5000) SELECT i, 1 FROM n")
	q := NewQuery("SELECT k, v FROM t ORDER BY k")
	s, err := p.Stream(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows := 0
	for r := s.Next(7); r != nil; r = s.Next(7) {
		for r.Next() {
			rows++
			if k, v := r.Int(), r.Int(); int(k) != rows || v != 1 {
				t.Fatalf("row %d is %d, %d", rows, k, v)
			}
		}
		if rows == 7 {
			mustExec(t, w, "UPDATE t SET v = 2")
			mustExec(t, w, "DELETE FROM t WHERE k % 2")
		}
	}
	if rows != 5000 || s.Err() != nil {
		t.Errorf("%d rows, %v", rows, s.Err())
	}
	checkNoReader(t, w) // though it isn't closed yet
}

// A stream that is closed early, or whose context ends, lets go of the snapshot, and its
// connection is good afterwards.
// A row of many MB doesn't stay in memory for the rest of the answer.
func TestStreamAfterLargeRow(t *testing.T) {
	_, w, _ := newDB(t)
	p := NewStreamPool(pathOf(t, w), 1)
	t.Cleanup(p.Close)
	mustExec(t, w, "INSERT INTO t SELECT value, zeroblob(CASE value WHEN 2 THEN 3000000 ELSE 10 END) FROM json_each('[1,2,3,4]')")
	s, err := p.Stream(t.Context(), NewQuery("SELECT k, v, 'x' FROM t ORDER BY k"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for k := range 4 {
		r := s.Next(1)
		if r.Len() != 1 {
			t.Fatalf("row %d: %v", k, s.Err())
		}
		if size := cap(r.buf); (size > keepBuffer) != (k == 1) {
			t.Errorf("a buffer of %d bytes for row %d", size, k)
		}
	}
}

func TestStreamEndsEarly(t *testing.T) {
	_, w, _ := newDB(t)
	p := NewStreamPool(pathOf(t, w), 1)
	t.Cleanup(p.Close)
	mustExec(t, w, "INSERT INTO t WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 5000) SELECT i, zeroblob(100) FROM n")
	q := NewQuery("SELECT k, v, 'x' FROM t ORDER BY k")
	begin := func(ctx context.Context, q *Query, rows int) *Stream {
		s, err := p.Stream(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		if rows > 0 && s.Next(rows).Len() != rows {
			t.Fatal("no rows")
		}
		return s
	}
	for _, rows := range []int{0, 1, 5} {
		s := begin(t.Context(), q, rows)
		if _, err := p.Stream(t.Context(), q); !errors.Is(err, ErrOpen) || !errors.Is(err, errBusy) {
			t.Fatalf("a second one of one: %v", err)
		}
		s.Close()
		s.Close()
		checkNoReader(t, w)
	}
	// The cancellation gets to SQLite from another goroutine, so an answer with an end could
	// be there as a whole before.
	endless := NewQuery("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n) SELECT t.k, t.v, 'x' FROM n CROSS JOIN t")
	for _, rows := range []int{0, 1, 5} {
		ctx, cancel := context.WithCancel(t.Context())
		s := begin(ctx, endless, rows)
		cancel()
		for deadline := time.Now().Add(10 * time.Second); s.Next(1) != nil; {
			if time.Now().After(deadline) {
				t.Fatal("it goes on")
			}
		}
		if !errors.Is(s.Err(), context.Canceled) {
			t.Errorf("err = %v", s.Err())
		}
		checkNoReader(t, w)
		s.Close()
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Stream(ctx, q); !errors.Is(err, context.Canceled) {
		t.Errorf("begun without a context: %v", err)
	}
	if n := len(p.idle); n != 1 {
		t.Errorf("%d connections were kept, want the one", n)
	}
	mustExec(t, w, "DELETE FROM t WHERE k > 3")
	mustExec(t, w, "UPDATE t SET v = x''")
	if rows, _ := streamed(t, p, q, 2); len(rows) != 3 {
		t.Errorf("%d rows afterwards", len(rows))
	}
}

// What a query finds only on its way is an error, after the pieces before it.
func TestStreamFails(t *testing.T) {
	_, w, _ := newDB(t)
	p := NewStreamPool(pathOf(t, w), 1)
	t.Cleanup(p.Close)
	mustExec(t, w, "INSERT INTO t VALUES (1, '{}'), (2, '{}'), (3, '{'), (4, '{}')")
	for sql, want := range map[string]error{
		"SELECT json_extract(v, '$.a') FROM t ORDER BY k":                            nil,
		"SELECT zeroblob(CASE k WHEN 3 THEN 150000000 ELSE 5 END) FROM t ORDER BY k": ErrTooLarge,
	} {
		s, err := p.Stream(t.Context(), NewQuery(sql))
		if err != nil {
			t.Fatal(err)
		}
		if s.Next(1).Len() != 1 || s.Next(1).Len() != 1 {
			t.Fatal("not the rows before", s.Err())
		}
		if r := s.Next(1); r != nil || s.Err() == nil || want != nil && !errors.Is(s.Err(), want) {
			t.Errorf("%d rows, %v", r.Len(), s.Err())
		}
		if s.Next(1) != nil {
			t.Error("a row after the error")
		}
		checkNoReader(t, w)
		mustExec(t, w, "DELETE FROM t WHERE k > 4")
		s.Close()
	}
	if _, err := p.Stream(t.Context(), NewQuery("SELECT k FROM nowhere")); err == nil || errors.Is(err, ErrOpen) {
		t.Errorf("err = %v", err)
	}
	if _, err := p.Stream(t.Context(), NewQuery("SELECT ?")); err == nil {
		t.Error("an argument is missing")
	}
	if len(p.sem) != 0 {
		t.Errorf("%d connections are still taken", len(p.sem))
	}
}

// checkNoReader fails if a read transaction is open: it would keep the WAL from
// starting over.
func checkNoReader(t *testing.T, w *sql.DB) {
	t.Helper()
	mustExec(t, w, "INSERT INTO t VALUES (NULL, 'new')")
	mustExec(t, w, "PRAGMA busy_timeout = 0")
	defer mustExec(t, w, "PRAGMA busy_timeout = 10000")
	var busy, log, done int
	if err := w.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &log, &done); err != nil {
		t.Fatal(err)
	}
	if busy != 0 || log != 0 {
		t.Errorf("a reader is left: busy %d, %d pages in the WAL", busy, log)
	}
}

func TestEndsItsTransaction(t *testing.T) {
	_, w, p := newDB(t)
	mustExec(t, w, "INSERT INTO t VALUES (1, 'a'), (2, 'b')")
	for _, sql := range []string{"SELECT v FROM t", "SELECT v FROM t LIMIT 1", "SELECT v FROM t WHERE k = 7", "SELECT json_extract(v, '$.a') FROM t"} {
		r, err := p.Query(t.Context(), NewQuery(sql))
		if err == nil {
			defer r.Close() // what it returned may still be in use
		} else if !strings.Contains(sql, "json") {
			t.Fatal(err)
		}
		checkNoReader(t, w)
	}
}

// TestContext ends queries that would run for minutes, and checks that the
// connection is good afterwards.
func TestContext(t *testing.T) {
	_, w, p := newDB(t)
	endless := NewQuery("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n) SELECT count(*) FROM n WHERE i < ?")
	one := NewQuery("SELECT 1")
	for i := range 20 {
		ctx, cancel := context.WithTimeout(t.Context(), time.Duration(i%4)*time.Millisecond)
		start := time.Now()
		_, err := p.Query(ctx, endless, 0)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("it took %s", d)
		}
		mustQuery(t, p, one).Close()
	}
	// A context that ends at about the same time as its query must not end the
	// one after it.
	for range 2000 {
		ctx, cancel := context.WithCancel(t.Context())
		go cancel()
		if r, err := p.Query(ctx, one); err == nil {
			r.Close()
		} else if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		mustQuery(t, p, one).Close()
	}
	checkNoReader(t, w)
}

func TestWaitsForConnection(t *testing.T) {
	_, _, p := newDB(t)
	for range maxConns {
		p.sem <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := p.Query(ctx, NewQuery("SELECT 1")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	go func() { time.Sleep(5 * time.Millisecond); <-p.sem }()
	mustQuery(t, p, NewQuery("SELECT 1")).Close()
}

func TestErrors(t *testing.T) {
	path, w, p := newDB(t)
	query := func(sql string, args ...any) error {
		_, err := p.Query(t.Context(), NewQuery(sql), args...)
		return err
	}
	code := func(err error) sqlite3.ErrNo {
		var e sqlite3.Error
		errors.As(err, &e)
		return e.Code
	}
	if err := query("SELECT absent FROM t"); code(err) != sqlite3.ErrError || !strings.Contains(err.Error(), "no such column: absent") {
		t.Error(err)
	}
	for _, args := range [][]any{{}, {1, 2}} {
		if err := query("SELECT k FROM t WHERE k = ?", args...); code(err) != sqlite3.ErrRange {
			t.Errorf("%d arguments for one: %v", len(args), err)
		}
	}
	if err := query("SELECT ?", struct{}{}); err == nil {
		t.Error("took a struct")
	}
	// Nothing can be written, not even by a statement that SQLite takes for a
	// query.
	for _, sql := range []string{"DELETE FROM t", "INSERT INTO t VALUES (9, 9) RETURNING k", "CREATE TABLE u (a)", "", "-- nothing"} {
		if err := query(sql); err == nil {
			t.Errorf("%q ran", sql)
		}
	}
	if r := mustQuery(t, p, NewQuery("PRAGMA query_only")); !r.Next() || !r.Bool() {
		t.Error("the connection can write")
	}

	// Damage every page but the first, where the schema is.
	mustExec(t, w, "INSERT INTO t WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 3000) SELECT i, zeroblob(50) FROM n")
	mustExec(t, w, "PRAGMA wal_checkpoint(TRUNCATE)")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	damaged := filepath.Join(t.TempDir(), "damaged.db")
	for i := 4096; i < len(b); i++ {
		b[i] = 0xa5
	}
	if err := os.WriteFile(damaged, b, 0o600); err != nil {
		t.Fatal(err)
	}
	p2 := NewPool(damaged)
	defer p2.Close()
	if _, err := p2.Query(t.Context(), NewQuery("SELECT count(v) FROM t")); code(err) != sqlite3.ErrCorrupt || !strings.Contains(err.Error(), "malformed") {
		t.Error(err)
	}
	if len(p2.idle) != 0 {
		t.Error("kept a connection that met a damaged page")
	}
}

func TestOpenFails(t *testing.T) {
	p := NewPool(filepath.Join(t.TempDir(), "no", "such.db"))
	defer p.Close()
	for range maxConns + 1 { // a failure gives its place back
		_, err := p.Query(t.Context(), NewQuery("SELECT 1"))
		var e sqlite3.Error
		if !errors.Is(err, ErrOpen) || !errors.As(err, &e) || e.Code != sqlite3.ErrCantOpen {
			t.Fatal(err)
		}
	}
	_, _, p = newDB(t)
	mustQuery(t, p, NewQuery("SELECT 1")).Close()
	p.Close()
	if _, err := p.Query(t.Context(), NewQuery("SELECT 1")); !errors.Is(err, ErrOpen) {
		t.Fatal(err)
	}
}

// A query is compiled once, whatever its arguments are.
func TestCompiledOnce(t *testing.T) {
	_, w, p := newDB(t)
	mustExec(t, w, "INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, NULL)")
	mustExec(t, w, "CREATE INDEX t_v ON t (v COLLATE NOCASE)")
	mustExec(t, w, "CREATE INDEX t_part ON t (k) WHERE v = 'a'")
	for sql, args := range map[string][][]any{
		"SELECT k FROM t ORDER BY k LIMIT ?":                      {{1}, {2}, {1}},
		"SELECT k FROM t WHERE k > ? ORDER BY k LIMIT ? OFFSET ?": {{0, 1, 0}, {1, 1, 1}, {0, 5, 2}},
		"SELECT * FROM (SELECT k FROM t ORDER BY k DESC LIMIT ?)": {{1}, {2}, {3}},
		"SELECT k FROM t WHERE v LIKE ?":                          {{"a%"}, {"%b"}, {"a%"}},
		"SELECT k FROM t WHERE v = ? AND k > ?":                   {{"a", 0}, {"b", 0}, {"a", 1}},
	} {
		q := NewQuery(sql)
		for _, a := range args {
			mustQuery(t, p, q, a...).Close()
		}
		c, err := p.get(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if n := c.recompiled(q); n != 0 {
			t.Errorf("%s: compiled again %d times", sql, n)
		}
		p.put(c, false)
	}
}

func TestSchemaChange(t *testing.T) {
	_, w, p := newDB(t)
	mustExec(t, w, "INSERT INTO t VALUES (1, 'a')")
	q := NewQuery("SELECT * FROM t")
	if r := mustQuery(t, p, q); !r.Next() || r.Int() != 1 || r.String() != "a" {
		t.Fatal("before")
	}
	mustExec(t, w, "ALTER TABLE t ADD COLUMN more TEXT DEFAULT 'b'")
	if r := mustQuery(t, p, q); !r.Next() || r.Int() != 1 || r.String() != "a" || r.String() != "b" {
		t.Fatal("after")
	}
}

func TestSweep(t *testing.T) {
	_, _, p := newDB(t)
	var cs []*conn
	for range keepConns + 3 {
		c, err := p.get(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	for _, c := range cs {
		p.put(c, false)
	}
	if !p.sweeping {
		t.Fatal("no sweep is planned")
	}
	p.sweep()
	if len(p.idle) != keepConns+3 {
		t.Fatal("closed connections that were just used")
	}
	p.mu.Lock()
	for _, c := range p.idle {
		c.used = c.used.Add(-idleTime)
	}
	p.mu.Unlock()
	p.sweep()
	if len(p.idle) != keepConns || p.sweeping {
		t.Fatalf("%d connections are left, sweeping %v", len(p.idle), p.sweeping)
	}
}

// An ahead pool takes little memory, and none once nothing happens.
func TestAheadPool(t *testing.T) {
	path, _, _ := newDB(t)
	p := NewAheadPool(path, 2)
	t.Cleanup(p.Close)
	if r := mustQuery(t, p, NewQuery("SELECT cache_size FROM pragma_cache_size")); !r.Next() || r.Int() != aheadCachePages {
		t.Error("the page cache has another size")
	}
	if len(p.idle) != 1 || !p.sweeping {
		t.Fatalf("%d connections, sweeping %v", len(p.idle), p.sweeping)
	}
	p.mu.Lock()
	p.idle[0].used = p.idle[0].used.Add(-idleTime)
	p.mu.Unlock()
	p.sweep()
	if len(p.idle) != 0 || p.sweeping {
		t.Errorf("%d connections are left, sweeping %v", len(p.idle), p.sweeping)
	}
	a, err := p.get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	soon, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := p.get(soon); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a third connection: %v", err)
	}
	p.put(a, false)
	p.put(b, false)
}

// TestReadsWhatWasCommitted: whoever was told that a write is done finds it,
// with many writers and the WAL starting over all the time.
func TestReadsWhatWasCommitted(t *testing.T) {
	_, w, p := newDB(t)
	mustExec(t, w, "PRAGMA wal_autocheckpoint = 5")
	q := NewQuery("SELECT v FROM t WHERE k = ?")
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 150 {
				k := g*1000 + i%10
				if _, err := w.Exec("INSERT INTO t VALUES (?, ?) ON CONFLICT DO UPDATE SET v = excluded.v", k, i); err != nil {
					t.Error(err)
					return
				}
				r, err := p.Query(context.Background(), q, k)
				if err != nil {
					t.Error(err)
					return
				}
				if !r.Next() || r.Int() != int64(i) {
					t.Errorf("writer %d doesn't see its write %d", g, i)
				}
				r.Close()
			}
		})
	}
	wg.Wait()
}

func TestBuilder(t *testing.T) {
	b := NewBuilder()
	for _, row := range [][]any{{nil, true, false}, {"a", []byte("b"), 1.5}, {[]byte(nil), []byte{}, time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)}} {
		if err := b.Add(row); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Add([]any{struct{}{}}); err == nil {
		t.Error("took a struct")
	}
	r := b.Rows()
	var got []string
	for r.Next() {
		for range 3 {
			v := r.Bytes()
			got = append(got, fmt.Sprintf("%q %v", v, v == nil))
		}
	}
	want := `"" true|"1" false|"0" false|"a" false|"b" false|"1.5" false|"" true|"" false|"2026-01-02 03:04:05.000006+00:00" false`
	if s := strings.Join(got, "|"); s != want {
		t.Errorf("got  %s\nwant %s", s, want)
	}
}

// TestDeclarations compares sqliteread.h with the header of the library that is
// linked.
func TestDeclarations(t *testing.T) {
	dir, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/mattn/go-sqlite3").Output()
	if err != nil {
		t.Skip(err)
	}
	theirs, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(dir)), "sqlite3-binding.h"))
	if err != nil {
		t.Skip(err) // a vendored or cleaned module cache
	}
	ours, err := os.ReadFile("sqliteread.h")
	if err != nil {
		t.Fatal(err)
	}
	vfs, err := os.ReadFile("vfs.h")
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("sqliteread.c")
	if err != nil {
		t.Fatal(err)
	}
	// These two declare and check one function each themselves.
	writer, err := os.ReadFile("walwrite.c")
	if err != nil {
		t.Fatal(err)
	}
	cache, err := os.ReadFile("cache.c")
	if err != nil {
		t.Fatal(err)
	}
	ours = slices.Concat(ours, vfs, writer, cache)
	source = slices.Concat(source, writer, cache)
	comments := regexp.MustCompile(`(?s)/\*.*?\*/`)
	decl := regexp.MustCompile(`(?sm)^(?:SQLITE_API|API)\s+([^;#]*?\b(sqlite3_\w+)\s*\([^;#]*\))\s*;`)
	squash := func(s string) string {
		s = regexp.MustCompile(`\s+`).ReplaceAllString(s, " ")
		s = regexp.MustCompile(` ?([*(),]) ?`).ReplaceAllString(s, "$1")
		// Names of parameters don't matter.
		return regexp.MustCompile(`([*)]|\b(?:int|sqlite3_int64)) ?[a-zA-Z]\w*([,)])`).ReplaceAllString(s, "$1$2")
	}
	want := map[string]string{}
	for _, m := range decl.FindAllSubmatch(comments.ReplaceAll(theirs, nil), -1) {
		want[string(m[2])] = squash(string(m[1]))
	}
	n := 0
	for _, m := range decl.FindAllSubmatch(ours, -1) {
		n++
		name, got := string(m[2]), squash(string(m[1]))
		if got != want[name] {
			t.Errorf("%s\n is declared %s\n the library %s", name, got, want[name])
		}
		if !bytes.Contains(source, []byte("NEED("+name+")")) {
			t.Errorf("cocoon_read_missing doesn't check %s", name)
		}
	}
	if n < 25 {
		t.Errorf("found only %d declarations", n)
	}
	structs := regexp.MustCompile(`(?ms)^struct (sqlite3_\w+) \{.*?^\};`)
	theirStructs := map[string]string{}
	for _, m := range structs.FindAllSubmatch(comments.ReplaceAll(theirs, nil), -1) {
		theirStructs[string(m[1])] = strings.ReplaceAll(squash(string(m[0])), " ", "")
	}
	n = 0
	for _, m := range structs.FindAllSubmatch(ours, -1) {
		n++
		if got, want := strings.ReplaceAll(squash(string(m[0])), " ", ""), theirStructs[string(m[1])]; got != want {
			t.Errorf("struct %s is\n%s\nin the library\n%s", m[1], got, want)
		}
	}
	if n != 4 {
		t.Errorf("found %d structs", n)
	}
	for _, m := range regexp.MustCompile(`#define (SQLITE_\w+)\s+(\w+)`).FindAllSubmatch(ours, -1) {
		if !regexp.MustCompile(`#\s*define\s+` + string(m[1]) + `\s+` + string(m[2]) + `\b`).Match(theirs) {
			t.Errorf("%s is not %s in the library", m[1], m[2])
		}
	}
}

// FuzzQuery stores values taken from data and reads them back, with a buffer of
// any size to begin with, as results and as arguments. Run it with -asan too:
//
//	CGO_CFLAGS="-g -O1" go test -asan -fuzz FuzzQuery ./internal/sqliteread
func FuzzQuery(f *testing.F) {
	for _, seed := range []string{"", "\x00", "\x05\x03abc", "\x40\x04\x03\x00\x00\x00\x23text\x00\x01\x02\x63", "\xff\x13\xff\xff\xff\x24\x00\xff\xfe"} {
		f.Add([]byte(seed))
	}
	for size := 1; size < 1<<17; size = size*2 + 1 {
		f.Add(append([]byte{byte(size), 3, 1}, bytes.Repeat([]byte{3, 250}, size/128+1)...))
	}
	_, w, p := newDB(f)
	all := NewQuery("SELECT k, v, v FROM t ORDER BY k")
	equal := NewQuery("SELECT v IS ?, v IS ?, ? IS v FROM t WHERE k = ?")
	f.Fuzz(func(t *testing.T, data []byte) {
		start := 1
		if len(data) > 0 {
			start, data = int(data[0])*7, data[1:]
		}
		// Each value is a tag and a size, and then its bytes, repeated so
		// that they can be more than data has.
		values := []any{}
		for len(data) >= 2 && len(values) < 100 {
			tag, n, rest := data[0], int(data[1]), data[2:]
			content := rest[:min(n, len(rest))]
			data = rest[len(content):]
			if tag>>4 != 0 && len(content) > 0 {
				content = bytes.Repeat(content, int(tag>>4)*37)
			}
			var number [8]byte
			copy(number[:], content)
			switch tag % 5 {
			case tagNull:
				values = append(values, nil)
			case tagInt:
				values = append(values, int64(binary.LittleEndian.Uint64(number[:])))
			case tagFloat:
				values = append(values, float64(int64(binary.LittleEndian.Uint64(number[:])))/8)
			case tagText:
				values = append(values, string(content))
			case tagBlob:
				values = append(values, append([]byte{}, content...))
			}
		}
		mustExec(t, w, "DELETE FROM t")
		want := NewBuilder()
		for k, v := range values {
			mustExec(t, w, "INSERT INTO t VALUES (?, ?)", k, v)
			if err := want.Add([]any{int64(k), v, v}); err != nil {
				t.Fatal(err)
			}
		}

		// Whatever the size of the buffer, the rows are the same.
		rowsPool.Put(&Rows{buf: make([]byte, 0, max(start, 1))})
		got := mustQuery(t, p, all)
		if got.Len() != len(values) || !bytes.Equal(got.buf, want.Rows().buf) {
			t.Fatalf("%d rows, want %d:\n got %.200x\nwant %.200x", got.Len(), len(values), got.buf, want.Rows().buf)
		}
		got.Close()
		want.Rows().Close()
		for k, v := range values {
			r := mustQuery(t, p, equal, v, v, v, k)
			if !r.Next() || !r.Bool() || !r.Bool() || !r.Bool() {
				t.Fatalf("the argument %.80v isn't what is stored", v)
			}
			r.Close()
		}
	})
}
