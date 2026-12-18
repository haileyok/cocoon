package server

import (
	"context"
	"database/sql"
	"errors"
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
	began, release := make(chan func() bool, 1), make(chan struct{})
	s.preloadFile = func(ctx context.Context, _ *sql.DB, rush func() bool) (db.Preloaded, error) {
		began <- rush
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
	if rush := <-began; !rush() {
		t.Error("no rush at the start")
	}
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
	s.preloadFile = func(ctx context.Context, _ *sql.DB, _ func() bool) (db.Preloaded, error) {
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
	s.preloadFile = func(_ context.Context, sqlDB *sql.DB, rush func() bool) (db.Preloaded, error) {
		calls++
		if rush != nil {
			t.Error("a backup is in a rush")
		}
		if err := sqlDB.Ping(); err != nil {
			t.Error(err)
		}
		if dirs, err := os.ReadDir(tmp); err != nil || len(dirs) != 1 {
			t.Errorf("%v, %v", dirs, err)
		} else if info, err := os.Stat(tmp + "/" + dirs[0].Name() + "/snapshot.db"); err != nil || info.Size() != 0 {
			t.Errorf("called after the snapshot: %v, %v", info, err)
		}
		return db.Preloaded{}, errors.New("disk trouble")
	}
	s.doBackup(t.Context())
	if calls != 1 || uploads != 1 {
		t.Fatalf("%d calls, %d uploads", calls, uploads)
	}
}

// What the server says about it: at the start always, before a backup only if it took
// long.
func TestPreloadLog(t *testing.T) {
	s := newTestServer(t)
	never := func() bool { return false }
	for _, c := range []struct {
		result db.Preloaded
		err    error
		start  string
		backup string
	}{
		{db.Preloaded{Done: true, Size: 5, Took: 2 * time.Second}, nil, `msg="read the database file ahead" bytes=5 duration=2s`, "read the database file ahead"},
		{db.Preloaded{Done: true, Size: 5, Took: time.Millisecond}, nil, "read the database file ahead", ""},
		{db.Preloaded{Size: 5, Room: 4}, nil, "bytes=5 available=4", ""},
		{db.Preloaded{}, errors.New("disk trouble"), "level=WARN", "disk trouble"},
		{db.Preloaded{}, nil, "", ""},
	} {
		s.preloadFile = func(context.Context, *sql.DB, func() bool) (db.Preloaded, error) { return c.result, c.err }
		for i, want := range []string{c.start, c.backup} {
			var out strings.Builder
			s.preload(t.Context(), slog.New(slog.NewTextHandler(&out, nil)), []func() bool{never, nil}[i])
			if want == "" && out.Len() > 0 || !strings.Contains(out.String(), want) {
				t.Errorf("%+v, %v: %q, want %q", c.result, c.err, out.String(), want)
			}
		}
	}
}

// It leaves the disk to migrations that are done in a few seconds, but not to longer
// ones, and is in a rush for a while only.
func TestPreloadAtStart(t *testing.T) {
	s := newTestServer(t)
	for _, c := range []struct{ listens, begins time.Duration }{
		{time.Second, time.Second}, {time.Minute, preloadLatest},
	} {
		synctest.Test(t, func(t *testing.T) {
			start, listening, began := time.Now(), make(chan struct{}), time.Duration(-1)
			s.preloadFile = func(_ context.Context, _ *sql.DB, rush func() bool) (db.Preloaded, error) {
				began = time.Since(start)
				time.Sleep(startRush - time.Second)
				if !rush() {
					t.Error("the rush ended early")
				}
				time.Sleep(time.Second)
				if rush() {
					t.Error("the rush doesn't end")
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
	s.preloadFile = func(context.Context, *sql.DB, func() bool) (db.Preloaded, error) {
		t.Error("began after the server was stopped")
		return db.Preloaded{}, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.preloadAtStart(ctx, s.logger, nil)
}
