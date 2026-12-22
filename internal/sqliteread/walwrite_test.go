package sqliteread

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
)

// walConn opens a connection for writing path, through the VFS or, without a name, through
// the usual one.
func walConn(t testing.TB, path, vfs, sync string) *sql.DB {
	t.Helper()
	dsn := "file:" + path + "?_journal_mode=WAL&_busy_timeout=10000&_synchronous=" + sync
	if vfs != "" {
		dsn += "&vfs=" + vfs
	}
	w, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	w.SetMaxOpenConns(1)
	t.Cleanup(func() { w.Close() })
	return w
}

func walWriter(t testing.TB) string {
	t.Helper()
	name := WALWriter()
	if name == "" {
		t.Fatal("no VFS")
	}
	return name
}

// writeCalls returns how many system calls for writing this thread has made. Those of the
// process would have what Go and other tests write meanwhile.
func writeCalls(t testing.TB) (n int) {
	t.Helper()
	b, err := os.ReadFile("/proc/thread-self/io")
	if err != nil {
		t.Skip(err)
	}
	_, after, _ := strings.Cut(string(b), "syscw: ")
	if _, err := fmt.Sscan(after, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestWALWriterCalls(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for _, tc := range []struct{ rows, most int }{{1, 1}, {10, 1}, {28, 1}, {200, 7}} {
		for _, sync := range []string{"NORMAL", "FULL"} {
			w := walConn(t, filepath.Join(t.TempDir(), "x.db"), walWriter(t), sync)
			mustExec(t, w, "CREATE TABLE t (k INTEGER PRIMARY KEY, v)")
			mustExec(t, w, "PRAGMA wal_autocheckpoint=0")
			mustExec(t, w, "INSERT INTO t VALUES (0, 0)")
			before := writeCalls(t)
			// Each on a page of its own, beside at most two of the tree.
			mustExec(t, w, "WITH RECURSIVE n(k) AS (VALUES(1) UNION ALL SELECT k + 1 FROM n WHERE k < ?) INSERT INTO t SELECT k, zeroblob(4000) FROM n", tc.rows)
			if n := writeCalls(t) - before; n < 1 || n > tc.most {
				t.Errorf("%s: %d calls to write %d pages, want 1 to %d", sync, n, tc.rows, tc.most)
			}
		}
	}
}

// walModel is a database with what should be in it.
type walModel struct {
	t         *testing.T
	path      string
	committed map[int]string // of each key: the version and the size
}

const walSchema = "CREATE TABLE t (k INTEGER PRIMARY KEY, version INTEGER, size INTEGER, fill BLOB); CREATE INDEX v ON t (version, size)"

func walRows(ctx context.Context, w interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}) (map[int]string, error) {
	rows, err := w.QueryContext(ctx, "SELECT k, version, size, length(fill) FROM t")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all := map[int]string{}
	for rows.Next() {
		var k, version, size, n int
		if err := rows.Scan(&k, &version, &size, &n); err != nil {
			return nil, err
		}
		if n != size {
			return nil, fmt.Errorf("row %d has %d bytes, not %d", k, n, size)
		}
		all[k] = fmt.Sprint(version, " ", size)
	}
	return all, rows.Err()
}

func healthy(ctx context.Context, w *sql.DB) error {
	var s string
	if err := w.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&s); err != nil {
		return err
	}
	if s != "ok" {
		return errors.New(s)
	}
	return nil
}

// afterKill returns what a process finds that opens the database now, if all others have
// been killed: there is no shared memory, so SQLite reads the WAL from its start.
func (m *walModel) afterKill(dir string) (map[int]string, error) {
	path := filepath.Join(dir, "killed.db")
	_ = os.Remove(path + "-shm")
	for _, end := range []string{"", "-wal"} {
		b, err := os.ReadFile(m.path + end)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(path+end, b, 0o600); err != nil {
			return nil, err
		}
	}
	w, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		return nil, err
	}
	defer w.Close()
	if err := healthy(m.t.Context(), w); err != nil {
		return nil, err
	}
	return walRows(m.t.Context(), w)
}

// Two connections write in turn, one of them with the VFS, whose small cache has pages of
// unfinished transactions go to the WAL. After each step the other one has to see what was
// committed, and so has a process that finds the files after a kill.
func TestWALWriterModel(t *testing.T) {
	steps, _ := strconv.Atoi(os.Getenv("WAL_STEPS"))
	if steps == 0 {
		steps = 400
	}
	seed, _ := strconv.ParseUint(os.Getenv("WAL_SEED"), 10, 64)
	for i, sync := range []string{"NORMAL", "FULL"} {
		t.Run(sync, func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, uint64(i)))
			ctx := t.Context()
			m := &walModel{t: t, path: filepath.Join(t.TempDir(), "x.db"), committed: map[int]string{}}
			dir := t.TempDir()
			a, b := walConn(t, m.path, walWriter(t), sync), walConn(t, m.path, "", sync)
			mustExec(t, a, walSchema)
			mustExec(t, a, "PRAGMA cache_size=8")
			mustExec(t, a, "PRAGMA wal_autocheckpoint=0")
			mustExec(t, b, "PRAGMA wal_autocheckpoint=0")
			version := 0
			var open []map[int]string // the states of a's transaction and of its savepoints
			did := map[string]int{}
			write := func(w *sql.DB, state map[int]string, rows int) {
				for range rows {
					version++
					k, size := r.IntN(150), 1+r.IntN(9000)
					if r.IntN(4) == 0 {
						mustExec(t, w, "DELETE FROM t WHERE k = ?", k)
						delete(state, k)
						continue
					}
					mustExec(t, w, "INSERT OR REPLACE INTO t VALUES (?, ?, ?, randomblob(?))", k, version, size, size)
					state[k] = fmt.Sprint(version, " ", size)
				}
			}
			for step := range steps {
				what := ""
				switch n := r.IntN(100); {
				case len(open) == 0 && n < 45:
					what = "begin"
					mustExec(t, a, "BEGIN IMMEDIATE")
					open = append(open, maps.Clone(m.committed))
				case len(open) == 0 && n < 65:
					what = "the other writes"
					mustExec(t, b, "BEGIN IMMEDIATE")
					write(b, m.committed, 1+r.IntN(8))
					mustExec(t, b, "COMMIT")
				case len(open) == 0 && n < 80:
					w, mode := a, []string{"PASSIVE", "RESTART", "TRUNCATE"}[r.IntN(3)]
					if n%2 == 0 {
						w = b
					}
					what = "checkpoint " + mode
					mustExec(t, w, "PRAGMA wal_checkpoint("+mode+")")
				case len(open) == 0 && n < 83:
					what = "vacuum"
					mustExec(t, a, "VACUUM")
				case len(open) == 0:
					what = "one statement"
					write(a, m.committed, 1)
				case n < 45:
					what = "write"
					write(a, open[len(open)-1], 1+r.IntN(6))
				case n < 52:
					what = "write much"
					write(a, open[len(open)-1], 60)
				case n < 65:
					what = "savepoint"
					mustExec(t, a, "SAVEPOINT s"+strconv.Itoa(len(open)))
					open = append(open, maps.Clone(open[len(open)-1]))
				case n < 78 && len(open) > 1:
					what = "back to a savepoint"
					at := 1 + r.IntN(len(open)-1)
					mustExec(t, a, "ROLLBACK TO s"+strconv.Itoa(at))
					open = append(open[:at], maps.Clone(open[at-1]))
				case n < 83 && len(open) > 1:
					what = "release"
					last := len(open) - 1
					mustExec(t, a, "RELEASE s"+strconv.Itoa(last))
					open[last-1] = open[last]
					open = open[:last]
				case n < 90:
					what = "rollback"
					mustExec(t, a, "ROLLBACK")
					open = nil
				default:
					what = "commit"
					mustExec(t, a, "COMMIT")
					m.committed, open = open[len(open)-1], nil
				}
				did[what]++
				// Reading the WAL has the connection write what it holds back.
				if len(open) > 0 && r.IntN(3) == 0 {
					if got, err := walRows(ctx, a); err != nil || !maps.Equal(got, open[len(open)-1]) {
						t.Fatalf("step %d, %s: the connection itself sees %d rows, want %d: %v", step, what, len(got), len(open[len(open)-1]), err)
					}
				}
				if got, err := walRows(ctx, b); err != nil || !maps.Equal(got, m.committed) {
					t.Fatalf("step %d, %s: the other connection sees %d rows, want %d: %v", step, what, len(got), len(m.committed), err)
				}
				if got, err := m.afterKill(dir); err != nil || !maps.Equal(got, m.committed) {
					t.Fatalf("step %d, %s: after a kill there would be %d rows, want %d: %v", step, what, len(got), len(m.committed), err)
				}
			}
			if len(did) != 14 {
				t.Errorf("only %v", did)
			}
			if err := healthy(ctx, b); err != nil {
				t.Error(err)
			}
		})
	}
}

// The file can't grow at some moment: a write comes back short, and the next one fails. The
// transaction fails then, and all goes on when there is room again.
func TestWALWriterNoRoom(t *testing.T) {
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var was syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &was); err != nil {
		t.Skip(err)
	}
	limit := func(n int64) {
		l := was
		if n >= 0 {
			l.Cur = uint64(n)
		}
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &l); err != nil {
			t.Fatal(err)
		}
	}
	defer limit(-1)
	for _, sync := range []string{"NORMAL", "FULL"} {
		m := &walModel{t: t, path: filepath.Join(t.TempDir(), "x.db"), committed: map[int]string{}}
		dir := t.TempDir()
		a, b := walConn(t, m.path, walWriter(t), sync), walConn(t, m.path, "", sync)
		mustExec(t, a, walSchema)
		mustExec(t, a, "PRAGMA cache_size=8")
		mustExec(t, a, "PRAGMA wal_autocheckpoint=0")
		r := rand.New(rand.NewPCG(1, 1))
		failed, spilled := 0, 0
		for i := range 150 {
			st, err := os.Stat(m.path + "-wal")
			if err != nil {
				t.Fatal(err)
			}
			limit(st.Size() + r.Int64N(300_000))
			state := maps.Clone(m.committed)
			tx, err := a.Begin()
			if err == nil {
				for j := range 1 + r.IntN(40) {
					k, size := r.IntN(100), 1+r.IntN(9000)
					if _, err = tx.Exec("INSERT OR REPLACE INTO t VALUES (?, ?, ?, randomblob(?))", k, i*1000+j, size, size); err != nil {
						spilled++
						_ = tx.Rollback()
						break
					}
					state[k] = fmt.Sprint(i*1000+j, " ", size)
				}
				if err == nil {
					err = tx.Commit()
				}
			}
			limit(-1)
			if err == nil {
				m.committed = state
			} else if failed++; !errors.As(err, new(sqlite3.Error)) {
				t.Fatal(err)
			} else {
				_, _ = a.Exec("ROLLBACK") // a failed COMMIT may leave it open
			}
			if got, err := walRows(t.Context(), a); err != nil || !maps.Equal(got, m.committed) {
				t.Fatalf("%d: the connection itself sees %d rows, want %d: %v", i, len(got), len(m.committed), err)
			}
			if got, err := walRows(t.Context(), b); err != nil || !maps.Equal(got, m.committed) {
				t.Fatalf("%d: the other connection sees %d rows, want %d: %v", i, len(got), len(m.committed), err)
			}
			if got, err := m.afterKill(dir); err != nil || !maps.Equal(got, m.committed) {
				t.Fatalf("%d: after a kill there would be %d rows, want %d: %v", i, len(got), len(m.committed), err)
			}
		}
		if failed < 20 || failed-spilled < 5 || spilled < 5 || failed > 140 {
			t.Errorf("%d transactions failed, %d of them before the commit: that says little", failed, spilled)
		}
	}
}

// Two processes write, one of them without the VFS, and are killed. All that they said is
// committed must be there, and nothing of a transaction without the rest of it.
func TestWALWriterKilled(t *testing.T) {
	if path := os.Getenv("WAL_KILLED"); path != "" {
		walWriteUntilKilled(t, path)
		return
	}
	rounds, _ := strconv.Atoi(os.Getenv("WAL_KILLS"))
	if rounds == 0 {
		rounds = 10
	}
	path := filepath.Join(t.TempDir(), "x.db")
	w := walConn(t, path, "", "NORMAL")
	mustExec(t, w, "CREATE TABLE t (who INTEGER, n INTEGER, part INTEGER, fill BLOB, PRIMARY KEY (who, part)); CREATE INDEX f ON t (n, part)")
	w.Close()
	var said [2]int
	commits := 0
	for round := range rounds {
		var children [2]*exec.Cmd
		var out [2]*bufio.Scanner
		for who := range children {
			c := exec.Command(os.Args[0], "-test.run=^TestWALWriterKilled$")
			c.Env = append(os.Environ(), "WAL_KILLED="+path, "WAL_WHO="+strconv.Itoa(who), "WAL_FROM="+strconv.Itoa(said[who]+1), "WAL_SYNC="+[]string{"NORMAL", "FULL"}[round%2])
			c.Stderr = os.Stderr
			pipe, err := c.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			children[who], out[who] = c, bufio.NewScanner(pipe)
		}
		for who := range children {
			if !out[who].Scan() { // the first commit, so that it is about them
				t.Fatalf("round %d: child %d ended", round, who)
			}
			said[who], _ = strconv.Atoi(out[who].Text())
		}
		time.Sleep(time.Duration(rand.IntN(60)) * time.Millisecond)
		// Now and then the one without the VFS goes on for a moment.
		_ = children[0].Process.Kill()
		if round%3 == 0 {
			time.Sleep(20 * time.Millisecond)
		}
		_ = children[1].Process.Kill()
		for who, c := range children {
			for out[who].Scan() {
				if n, err := strconv.Atoi(out[who].Text()); err == nil {
					said[who] = n
					commits++
				}
			}
			_ = c.Wait()
		}
		w := walConn(t, path, "", "NORMAL")
		if err := healthy(t.Context(), w); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		for who := range said {
			var least, most, rows, want int
			if err := w.QueryRow("SELECT MIN(n), MAX(n), COUNT(*), MAX(part) + 1 FROM t WHERE who = ?", who).Scan(&least, &most, &rows, &want); err != nil {
				t.Fatal(err)
			}
			// The last commit may have been without a word.
			if least != most || rows != want || most < said[who] || most > said[who]+1 {
				t.Fatalf("round %d: writer %d said %d; there are %d rows of %d, from %d to %d", round, who, said[who], rows, want, least, most)
			}
			said[who] = most
		}
		w.Close()
	}
	t.Logf("%d commits in %d rounds", commits, rounds)
}

func walWriteUntilKilled(t *testing.T, path string) {
	who, _ := strconv.Atoi(os.Getenv("WAL_WHO"))
	n, _ := strconv.Atoi(os.Getenv("WAL_FROM"))
	vfs := ""
	if who == 0 {
		vfs = walWriter(t)
	}
	w := walConn(t, path, vfs, os.Getenv("WAL_SYNC"))
	mustExec(t, w, "PRAGMA cache_size=20")
	mustExec(t, w, "PRAGMA wal_autocheckpoint=200")
	time.AfterFunc(20*time.Second, func() { os.Exit(1) }) // the test is gone
	for ; ; n++ {
		mustExec(t, w, "BEGIN IMMEDIATE")
		// All rows of a writer have the number of its last transaction.
		mustExec(t, w, "DELETE FROM t WHERE who = ?", who)
		for part := range 1 + rand.IntN(50) {
			mustExec(t, w, "INSERT INTO t VALUES (?, ?, ?, randomblob(?))", who, n, part, rand.IntN(9000))
		}
		mustExec(t, w, "COMMIT")
		fmt.Println(n)
	}
}
