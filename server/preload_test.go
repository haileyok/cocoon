package server

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/labstack/echo/v4"
)

// The server listens while its file is still being read, and only the check of the
// repos waits for that.
func TestServeWhilePreloading(t *testing.T) {
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	newUncheckedRepo(t, s, "preload", 5)
	checked := func() bool { return len(listUnchecked(t, s)) == 0 }
	if checked() {
		t.Fatal("nothing to check")
	}
	s.echo = echo.New()
	s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
	began, release := make(chan struct{}, 1), make(chan struct{})
	s.preloadFile = func(ctx context.Context, _ *sql.DB, pace db.Pace) (db.Preloaded, error) {
		began <- struct{}{}
		select {
		case <-release:
			return db.Preloaded{Done: true, Size: 1}, nil
		case <-ctx.Done():
			return db.Preloaded{}, ctx.Err()
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	waitForStatus(t, "http://"+s.httpd.Addr+"/xrpc/_health", nil)
	defer s.stopSpaceWorkers()
	<-began
	time.Sleep(200 * time.Millisecond)
	if checked() {
		t.Error("the repos were checked before the file was read")
	}
	close(release)
	for start := time.Now(); !checked(); time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("the repos were never checked")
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
}

func TestServeStopsPreload(t *testing.T) {
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	s.echo = echo.New()
	s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
	stopped := make(chan struct{})
	s.preloadFile = func(ctx context.Context, _ *sql.DB, _ db.Pace) (db.Preloaded, error) {
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond) // the read under way
		close(stopped)
		return db.Preloaded{}, ctx.Err()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	waitForStatus(t, "http://"+s.httpd.Addr+"/xrpc/_health", nil)
	defer s.stopSpaceWorkers()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve didn't end")
	}
	select {
	case <-stopped:
	default:
		t.Error("Serve returned while the file was still being read")
	}
}

// A backup has the file read first, without a rush, and goes on if that fails.
func TestBackupPreloads(t *testing.T) {
	isolateAWSEnv(t)
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	uploads := 0
	endpoint := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { uploads++ }))
	defer endpoint.Close()
	s.s3Config = &S3Config{BackupsEnabled: true, Endpoint: endpoint.URL, Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
	calls := 0
	s.preloadFile = func(_ context.Context, sqlDB *sql.DB, pace db.Pace) (db.Preloaded, error) {
		calls++
		if pace != db.One {
			t.Error("a backup reads more than one step at a time")
		}
		if err := sqlDB.Ping(); err != nil {
			t.Error(err)
		}
		if dirs, err := os.ReadDir(tmp); err != nil || len(dirs) != 1 {
			t.Errorf("%v, %v", dirs, err)
		} else if info, err := os.Stat(tmp + "/" + dirs[0].Name() + "/snapshot.db"); err != nil || info.Size() != 0 {
			t.Errorf("called after the snapshot: %v, %v", info, err)
		}
		if _, _, ok := s.wholeReads.giveWay(t.Context()); ok {
			t.Error("others may read the whole file beside a backup")
		}
		return db.Preloaded{}, errors.New("disk trouble")
	}
	s.doBackup(t.Context())
	if _, end, ok := s.wholeReads.giveWay(t.Context()); !ok {
		t.Error("nobody else may read the whole file after a backup")
	} else {
		end()
	}
	if calls != 1 || uploads != 1 {
		t.Fatalf("%d calls, %d uploads", calls, uploads)
	}
}

// What the server says about it: at the start always, before a backup only if it took
// long.
func TestPreloadLog(t *testing.T) {
	s := newTestServer(t)
	for _, c := range []struct {
		result db.Preloaded
		err    error
		start  string
		backup string
	}{
		{db.Preloaded{Done: true, Size: 5, Took: 2 * time.Second}, nil, `msg="read the database file ahead" bytes=5 duration=2s paused=0s`, "read the database file ahead"},
		{db.Preloaded{Done: true, Size: 5, Took: time.Minute, Paused: 59500 * time.Millisecond}, nil, "duration=1m0s paused=59.5s", ""},
		{db.Preloaded{Done: true, Size: 5, Took: time.Millisecond}, nil, "read the database file ahead", ""},
		{db.Preloaded{Size: 5, Room: 4}, nil, "bytes=5 available=4", ""},
		{db.Preloaded{}, errors.New("disk trouble"), "level=WARN", "disk trouble"},
		{db.Preloaded{}, nil, "", ""},
	} {
		s.preloadFile = func(context.Context, *sql.DB, db.Pace) (db.Preloaded, error) { return c.result, c.err }
		for i, want := range []string{c.start, c.backup} {
			var out strings.Builder
			s.preload(t.Context(), slog.New(slog.NewTextHandler(&out, nil)), i == 0, db.One)
			if want == "" && out.Len() > 0 || !strings.Contains(out.String(), want) {
				t.Errorf("%+v, %v: %q, want %q", c.result, c.err, out.String(), want)
			}
		}
	}
}

// It leaves the disk to migrations that are done in a few seconds, but not to longer
// ones.
func TestPreloadAtStart(t *testing.T) {
	s := newTestServer(t)
	for _, c := range []struct{ listens, begins time.Duration }{
		{time.Second, time.Second}, {time.Minute, preloadLatest},
	} {
		synctest.Test(t, func(t *testing.T) {
			start, listening, began := time.Now(), make(chan struct{}), time.Duration(-1)
			s.preloadFile = func(_ context.Context, _ *sql.DB, pace db.Pace) (db.Preloaded, error) {
				if began = time.Since(start); pace != db.Half {
					t.Errorf("pace %d", pace)
				}
				return db.Preloaded{}, nil
			}
			go func() {
				time.Sleep(c.listens)
				close(listening)
			}()
			s.preloadAtStart(t.Context(), s.logger, listening)
			if began != c.begins {
				t.Errorf("listens after %v: began after %v, want %v", c.listens, began, c.begins)
			}
			time.Sleep(c.listens)
		})
	}
	s.preloadFile = func(context.Context, *sql.DB, db.Pace) (db.Preloaded, error) {
		t.Error("began after the server was stopped")
		return db.Preloaded{}, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.preloadAtStart(ctx, s.logger, nil)
}

// Ahead of a backup it takes a tenth of the time, begins early enough for that, and
// never holds the backup up.
func TestPreloadBefore(t *testing.T) {
	s := newTestServer(t)
	synctest.Test(t, func(t *testing.T) {
		takes := time.Second // without pauses
		var began, ended time.Duration
		var next time.Time
		s.preloadFile = func(ctx context.Context, _ *sql.DB, pace db.Pace) (db.Preloaded, error) {
			began = time.Until(next)
			defer func() { ended = time.Until(next) }()
			if pace != db.Tenth {
				t.Errorf("pace %d", pace)
			}
			select {
			case <-time.After(10 * takes):
				return db.Preloaded{Done: true, Size: 1, Took: 10 * takes, Paused: 9 * takes}, nil
			case <-ctx.Done():
				return db.Preloaded{Size: 1}, ctx.Err()
			}
		}
		for i, c := range []struct{ takes, began, ended time.Duration }{
			{time.Second, minPreloadAhead, minPreloadAhead - 10*time.Second},
			// Longer than ever before: it goes on until the backup, and has more time the next time.
			{time.Minute, minPreloadAhead, 0},
			{time.Minute, 30 * time.Minute, 20 * time.Minute},
			{time.Second, 30 * time.Minute, 30*time.Minute - 10*time.Second},
			{time.Hour, 30 * time.Minute, 0},
		} {
			takes, next = c.takes, time.Now().Add(time.Hour)
			s.preloadBefore(t.Context(), s.logger, next)
			if began != c.began || ended != c.ended {
				t.Errorf("%d: began %v and ended %v before the backup, want %v and %v", i, began, ended, c.began, c.ended)
			}
			time.Sleep(time.Until(next))
		}

		// After that it goes by the slowest so far.
		s.slowestPreload.Store(0)
		for i, c := range []struct{ takes, began time.Duration }{
			{29 * time.Second, minPreloadAhead}, {time.Second, 348 * time.Second}, {29 * time.Second, 348 * time.Second},
		} {
			takes, next = c.takes, time.Now().Add(time.Hour)
			s.preloadBefore(t.Context(), s.logger, next)
			if began != c.began || ended != began-10*takes {
				t.Errorf("%d: began %v and ended %v before the backup, want %v", i, began, ended, c.began)
			}
		}
	})
}

// The backups begin when they should, however long the reading takes, and each reads
// what is missing.
func TestBackupRoutineReadsAhead(t *testing.T) {
	isolateAWSEnv(t)
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	s.s3Config = &S3Config{BackupsEnabled: true, Endpoint: "http://localhost:1", Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
	previous := http.DefaultTransport
	defer func() { http.DefaultTransport = previous }()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var events []string
		note := func(what string) { events = append(events, what+" "+time.Since(start).String()) }
		http.DefaultTransport = backupTransport(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			note("upload")
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
		})
		s.preloadFile = func(ctx context.Context, _ *sql.DB, pace db.Pace) (db.Preloaded, error) {
			if pace == db.One {
				note("rest")
				return db.Preloaded{Done: true, Size: 1}, nil
			}
			note("ahead")
			<-ctx.Done()
			return db.Preloaded{Size: 1}, ctx.Err()
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go s.backupRoutine(ctx)
		time.Sleep(151 * time.Minute) // not when the third read begins
		cancel()
		synctest.Wait()
		want := "rest 0s, upload 0s, ahead 55m0s, rest 1h0m0s, upload 1h0m0s, ahead 1h30m0s, rest 2h0m0s, upload 2h0m0s, ahead 2h30m0s"
		if got := strings.Join(events, ", "); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	})
}
