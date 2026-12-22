package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// fakeMapper maps a file that is in memory or not, as SQLitePool does.
type fakeMapper struct {
	sync.Mutex // for all of it, and what preloadFile notes
	inMemory   bool
	err        error // or why it can't be mapped
	ended      func(error)
	calls      []time.Time
}

func (f *fakeMapper) MapReads(_ context.Context, ended func(error)) error {
	f.Lock()
	defer f.Unlock()
	f.calls = append(f.calls, time.Now())
	if f.ended == nil {
		f.ended = ended
	}
	if f.err != nil {
		return f.err
	}
	if !f.inMemory {
		return sqliteread.ErrNotInMemory
	}
	return nil
}

// after waits for d, and until everybody else waits too, and locks f for do.
func (f *fakeMapper) after(d time.Duration, do func()) {
	time.Sleep(d)
	synctest.Wait()
	f.Lock()
	defer f.Unlock()
	do()
}

// lines counts what was logged since the last call.
type lines struct {
	sync.Mutex
	bytes.Buffer
}

func (l *lines) Write(b []byte) (int, error) {
	l.Lock()
	defer l.Unlock()
	return l.Buffer.Write(b)
}

func (l *lines) check(t testing.TB, when string, want ...string) {
	t.Helper()
	l.Lock()
	got := l.String()
	l.Reset()
	l.Unlock()
	if n := strings.Count(got, "\n"); n != len(want) {
		t.Errorf("%s: %d lines, want %d:\n%s", when, n, len(want), got)
	}
	for _, w := range want {
		before, after, found := strings.Cut(got, w)
		if !found {
			t.Errorf("%s: no %q in\n%s", when, w, got)
		}
		got = before + after
	}
}

const (
	gone = "isn't in memory as a whole any more"
	back = "is in memory as a whole"
)

func newMappedReads(s *Server, f *fakeMapper, l *lines) *mappedReads {
	return &mappedReads{s: s, logger: slog.New(slog.NewTextHandler(l, nil)), pool: f, over: make(chan error, 1)}
}

// TestMappedReads: the mapping comes back after a minute if the file is in memory by
// then. If it isn't, or if the mapping doesn't last, the server waits longer each time, up
// to an hour. The log has a line for each time that it's gone or back, and no others.
func TestMappedReads(t *testing.T) {
	s := newTestServer(t)
	synctest.Test(t, func(t *testing.T) {
		f, l := &fakeMapper{inMemory: true}, new(lines)
		reads, room := 0, false
		s.preloadFile = func(_ context.Context, _ *sql.DB, pace db.Pace) (db.Preloaded, error) {
			f.Lock()
			defer f.Unlock()
			if reads++; pace != db.Tenth {
				t.Errorf("pace %d", pace)
			}
			if !room {
				return db.Preloaded{Size: 5, Room: 4}, nil
			}
			f.inMemory = true
			return db.Preloaded{Done: true, Size: 5, Room: 6}, nil
		}
		m := newMappedReads(s, f, l)
		if !m.try(t.Context()) || !m.mapped {
			t.Fatal("not mapped")
		}
		ctx, stop := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			m.run(ctx)
		}()
		l.check(t, "at the start")
		f.after(3*time.Hour, func() {
			if len(f.calls) != 1 {
				t.Errorf("%d calls while it's mapped", len(f.calls))
			}
		})

		// It lasts for a moment only: waits of 1, 2, 4 ... 60, 60 minutes.
		for i, want := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
			want *= time.Minute
			from := time.Now()
			f.ended(sqliteread.ErrNotInMemory)
			f.after(want-time.Second, func() { l.check(t, fmt.Sprint("gone ", i), gone) })
			f.after(2*time.Second, func() {
				l.check(t, fmt.Sprint("back ", i), back)
				if got := f.calls[len(f.calls)-1].Sub(from); got != want || len(f.calls) != i+2 || reads != 0 {
					t.Errorf("back after %v, %d calls and %d reads, want %v", got, len(f.calls), reads, want)
				}
			})
		}

		// It lasted for an hour, so it begins with a minute again. The file isn't in memory, and there's no room.
		var from time.Time
		f.after(time.Hour, func() {
			f.inMemory, f.calls, from = false, nil, time.Now()
		})
		f.ended(sqliteread.ErrNotInMemory)
		f.after(6*time.Hour, func() {
			l.check(t, "no room", gone)
			var tried []string
			for _, at := range f.calls {
				tried = append(tried, fmt.Sprint(at.Sub(from).Minutes()))
			}
			if got := strings.Join(tried, " "); got != "1 3 7 15 31 63 123 183 243 303" || reads != len(f.calls) {
				t.Errorf("tried after %s minutes, and read %d times", got, reads)
			}
			room = true
		})
		f.after(time.Hour, func() { l.check(t, "read", back) })

		f.ended(sqliteread.ErrNotInMemory)
		f.after(0, func() { l.check(t, "before the end", gone) })
		stop()
		synctest.Wait()
		select {
		case <-stopped:
		default:
			t.Error("still running")
		}
		l.check(t, "the end")
	})
}

// TestMappedReadsStops: there's no other try where the file can't be mapped, or after a
// page couldn't be read, whenever the server hears of that.
func TestMappedReadsStops(t *testing.T) {
	s := newTestServer(t)
	for _, c := range []struct {
		name  string
		ended error // before the try
		err   error
		tries int
		want  []string
	}{
		{"a page", sqliteread.ErrPage, nil, 1, []string{"level=ERROR"}},
		{"a page after it was given up", sqliteread.ErrNotInMemory, sqliteread.ErrPage, 2, []string{gone, "level=ERROR"}},
		{"not possible", sqliteread.ErrNotInMemory, syscall.ENODEV, 2, []string{gone, `error="no such device"`}},
	} {
		synctest.Test(t, func(t *testing.T) {
			f, l := &fakeMapper{inMemory: true}, new(lines)
			m := newMappedReads(s, f, l)
			m.try(t.Context())
			f.err = c.err
			f.ended(c.ended)
			m.run(t.Context()) // returns
			l.check(t, c.name, c.want...)
			if len(f.calls) != c.tries {
				t.Errorf("%s: %d tries", c.name, len(f.calls))
			}
		})
	}
	f, l := &fakeMapper{err: syscall.ENODEV}, new(lines)
	if newMappedReads(s, f, l).try(t.Context()) {
		t.Error("there's no use in trying again, but it says so")
	}
	l.check(t, "at the start", "level=INFO")
}

// TestMappedReadsGivesWay: what the mapping needs isn't read while a backup runs or reads
// ahead, and ends when one begins, or the server stops.
func TestMappedReadsGivesWay(t *testing.T) {
	s := newTestServer(t)
	synctest.Test(t, func(t *testing.T) {
		f, l := &fakeMapper{}, new(lines)
		reading, reads := false, 0
		s.preloadFile = func(ctx context.Context, _ *sql.DB, pace db.Pace) (db.Preloaded, error) {
			f.Lock()
			if reading {
				t.Error("two read the file at once")
			}
			reading = true
			reads++
			f.Unlock()
			defer func() {
				f.Lock()
				defer f.Unlock()
				reading = false
			}()
			select {
			case <-time.After(10 * time.Minute):
				return db.Preloaded{Done: true, Size: 1}, nil
			case <-ctx.Done():
				time.Sleep(time.Second) // for a slow disk
				return db.Preloaded{Size: 1}, ctx.Err()
			}
		}
		ctx, stop := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			newMappedReads(s, f, l).run(ctx)
		}()
		f.after(2*time.Minute, func() {
			if !reading {
				t.Fatal("it doesn't read the file")
			}
		})
		start := time.Now()
		s.preloadBefore(t.Context(), s.logger, start.Add(minPreloadAhead)) // at once, until the backup
		tried := 0
		f.after(0, func() {
			if took := time.Since(start); took != minPreloadAhead+time.Second || reads != 2 {
				t.Errorf("read ahead for the backup for %v, in %d reads", took, reads)
			}
			tried = len(f.calls)
		})

		end := s.wholeReads.begin() // a backup
		f.after(2*time.Hour, func() {
			if reads != 2 || len(f.calls) == tried {
				t.Errorf("%d reads and %d tries while a backup runs", reads, len(f.calls)-tried)
			}
		})
		end()
		for again := false; !again; {
			f.after(time.Minute, func() { again = reading })
			if time.Since(start) > 4*time.Hour {
				t.Fatal("it doesn't read the file after the backup")
			}
		}
		start = time.Now()
		stop()
		<-stopped
		if took := time.Since(start); took != time.Second {
			t.Errorf("it took %v to stop", took)
		}
		l.check(t, "all the time")
	})
}

// TestPreloadedIsMapped: once the server has read its file ahead after its start, queries
// need no system call for a page, not even for the first time. A later preload maps
// nothing, and neither does the start if that is switched off, or if the file wasn't read.
func TestPreloadedIsMapped(t *testing.T) {
	if f, err := os.Open(os.Args[0]); err != nil {
		t.Fatal(err)
	} else if _, err := sqliteread.Map(f, nil); errors.Is(err, syscall.ENOTSUP) {
		t.Skip(err)
	}
	const n = 2000
	for _, c := range []struct {
		name              string
		off, later, short bool
	}{{"at the start", false, false, false}, {"switched off", true, false, false}, {"later", false, true, false}, {"not all read", false, false, true}} {
		s := newTestServer(t)
		s.mapDatabase = !c.off
		blocks := make([]models.Block, n)
		for i := range blocks {
			blocks[i] = models.Block{Did: "did:plc:mapped", Cid: []byte(strconv.Itoa(i)), Rev: "3", Value: make([]byte, 2000)}
		}
		if err := s.db.Client().CreateInBatches(blocks, 100).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Exec(t.Context(), "PRAGMA wal_checkpoint(TRUNCATE)", nil).Error; err != nil {
			t.Fatal(err)
		}
		s.preloadFile = func(context.Context, *sql.DB, db.Pace) (db.Preloaded, error) {
			return db.Preloaded{Done: !c.short, Size: 1}, nil
		}
		var out bytes.Buffer
		m := s.preload(t.Context(), slog.New(slog.NewTextHandler(&out, nil)), !c.later, db.One)
		if goesOn := !c.off && !c.later; (m != nil) != goesOn {
			t.Errorf("%s: the server goes on with %+v", c.name, m)
		}
		mapped := !c.off && !c.later && !c.short
		if got := strings.Contains(out.String(), "mapped=true"); got != mapped {
			t.Errorf("%s: logged %s", c.name, &out)
		}

		before := readCalls(t)
		rows, err := s.db.ReadAll(t.Context(), sqliteread.NewQuery("SELECT value FROM blocks WHERE did = ?"), blocks[0].Did)
		if err != nil {
			t.Fatal(err)
		}
		got := 0
		for rows.Next() {
			got++
		}
		rows.Close()
		if made := readCalls(t) - before; got != n || (made < n/20) != mapped {
			t.Errorf("%s: %d system calls to read %d of %d rows", c.name, made, got, n)
		}
	}
}

// readCalls returns how many system calls for reading this process has made.
func readCalls(t testing.TB) int {
	t.Helper()
	b, err := os.ReadFile("/proc/self/io")
	if err != nil {
		t.Skip(err)
	}
	n, err := strconv.Atoi(string(regexp.MustCompile(`syscr: (\d+)`).FindSubmatch(b)[1]))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestServeKeepsMapping: the server goes on with the mapping after its start, and ends that
// when it stops.
func TestServeKeepsMapping(t *testing.T) {
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	s.echo = echo.New()
	s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
	s.mapDatabase = true
	s.preloadFile = func(context.Context, *sql.DB, db.Pace) (db.Preloaded, error) {
		return db.Preloaded{Size: 5, Room: 4}, nil // so the first try is later
	}
	runs := func() bool {
		stacks := make([]byte, 4<<20)
		return bytes.Contains(stacks[:runtime.Stack(stacks, true)], []byte("(*mappedReads).run("))
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	defer s.stopSpaceWorkers()
	for start := time.Now(); !runs(); time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("nothing tries to map the file later")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve didn't end")
	}
	if runs() {
		t.Error("it goes on after the server has stopped")
	}
}
