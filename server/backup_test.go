package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

func TestBackupRestore(t *testing.T) {
	isolateAWSEnv(t)
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	account := s.createTestAccount(t, "restore.pds.test")
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || !strings.HasPrefix(r.URL.Path, "/bucket/cocoon-backup-") || !strings.HasSuffix(r.URL.Path, ".db") {
			t.Errorf("unexpected backup request: %s %s", r.Method, r.URL.Path)
		}
		files, err := os.ReadDir(tmp)
		if err != nil || len(files) != 1 {
			t.Errorf("expected one temporary snapshot: %v, %v", files, err)
		} else if info, err := files[0].Info(); err != nil || info.Mode().Perm() != 0700 {
			t.Errorf("the snapshot's directory should be private: %v, %v", info, err)
		} else if info, err := os.Stat(filepath.Join(tmp, files[0].Name(), "snapshot.db")); err != nil || info.Mode().Perm() != 0600 {
			t.Errorf("snapshot should be private: %v, %v", info, err)
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if err := os.WriteFile("uploaded.db", data, 0600); err != nil {
			t.Error(err)
		}
	}))
	defer endpoint.Close()
	s.s3Config = &S3Config{BackupsEnabled: true, Endpoint: endpoint.URL, Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
	start := time.Now()
	s.doBackup(t.Context())
	if files, err := os.ReadDir(tmp); err != nil || len(files) != 0 {
		t.Errorf("temporary files after upload: %v, %v", files, err)
	}
	marker, err := os.ReadFile("last-backup.txt")
	if err != nil {
		t.Fatal(err)
	}
	if stamp, err := time.Parse(time.RFC3339Nano, string(marker)); err != nil || stamp.Before(start) {
		t.Fatalf("unexpected backup timestamp %q: %v", marker, err)
	}
	restored, err := sql.Open("sqlite3", "file:uploaded.db?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var result string
	if err := restored.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil || result != "ok" {
		t.Fatalf("backup integrity: %s, %v", result, err)
	}
	var key []byte
	if err := restored.QueryRow("SELECT signing_key FROM repos WHERE did = ?", account.Did).Scan(&key); err != nil || !bytes.Equal(key, account.SigningKey) {
		t.Fatalf("restored account signing key mismatch: %v", err)
	}
}

type backupTransport func(*http.Request) (*http.Response, error)

func (f backupTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBackupRoutineSlowUpload(t *testing.T) {
	isolateAWSEnv(t)
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	s.s3Config = &S3Config{BackupsEnabled: true, Endpoint: "http://localhost:1", Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
	previous := http.DefaultTransport
	defer func() { http.DefaultTransport = previous }()
	synctest.Test(t, func(t *testing.T) {
		var attempts []time.Duration
		start := time.Now()
		http.DefaultTransport = backupTransport(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			attempts = append(attempts, time.Since(start))
			if len(attempts) > 1 {
				// S3 stops responding. The worker should eventually try again.
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			// Keep making progress for more than an hour.
			for range 3 {
				select {
				case <-r.Context().Done():
					return nil, r.Context().Err()
				case <-time.After(25 * time.Minute):
				}
				if _, err := io.CopyN(io.Discard, r.Body, r.ContentLength/3); err != nil {
					return nil, err
				}
			}
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go s.backupRoutine(ctx)
		time.Sleep(280 * time.Minute)
		synctest.Wait()
		if len(attempts) != 3 || attempts[0] != 0 || attempts[1] != 150*time.Minute || attempts[2] != 270*time.Minute {
			t.Errorf("upload starts: %v, want 0, 150 and 270 minutes", attempts)
		}
		marker, err := os.ReadFile("last-backup.txt")
		if err != nil || string(marker) != start.Add(75*time.Minute).Format(time.RFC3339Nano) {
			t.Errorf("expected the slow backup to succeed, got %q: %v", marker, err)
		}
	})
}

// TestBackupTimes checks when backups start: an hour after the one before, and
// after a break as long as that one took, whether it failed or not.
func TestBackupTimes(t *testing.T) {
	isolateAWSEnv(t)
	previous := http.DefaultTransport
	defer func() { http.DefaultTransport = previous }()
	type upload struct {
		minutes int
		failed  bool
	}
	for _, c := range []struct {
		name    string
		last    int // the last good backup, minutes before the start
		uploads []upload
		want    []int // when each starts, in minutes
		waits   int   // how often the log says that the next one waits
	}{
		{"quick", -1, []upload{{}, {}, {}}, []int{0, 60, 120}, 0},
		{"up to half an hour", -1, []upload{{minutes: 29}, {minutes: 30}, {}}, []int{0, 60, 120}, 0},
		{"longer", -1, []upload{{minutes: 31}, {minutes: 5}, {}}, []int{0, 62, 122}, 1},
		{"twice longer", -1, []upload{{minutes: 55}, {minutes: 45}, {}}, []int{0, 110, 200}, 2},
		{"failed at once", -1, []upload{{failed: true}, {failed: true}, {}}, []int{0, 60, 120}, 0},
		{"failed after a while", -1, []upload{{minutes: 50, failed: true}, {}, {}}, []int{0, 100, 160}, 1},
		{"after a restart", 20, []upload{{}, {minutes: 40}, {}}, []int{60, 120, 200}, 1},
		{"after a long stop", 61, []upload{{}, {}, {}}, []int{0, 60, 120}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			s := newTestServer(t)
			s.s3Config = &S3Config{BackupsEnabled: true, Endpoint: "http://localhost:1", Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
			var output bytes.Buffer
			s.logger = slog.New(slog.NewTextHandler(&output, nil))
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				if c.last >= 0 {
					if err := os.WriteFile(lastBackupFile, []byte(start.Add(-time.Duration(c.last)*time.Minute).Format(time.RFC3339Nano)), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				var starts []int
				http.DefaultTransport = backupTransport(func(r *http.Request) (*http.Response, error) {
					defer r.Body.Close()
					starts = append(starts, int(time.Since(start)/time.Minute))
					var u upload
					if len(starts) <= len(c.uploads) {
						u = c.uploads[len(starts)-1]
					}
					select {
					case <-r.Context().Done():
						return nil, r.Context().Err()
					case <-time.After(time.Duration(u.minutes) * time.Minute):
					}
					if _, err := io.Copy(io.Discard, r.Body); err != nil {
						return nil, err
					}
					status := http.StatusOK
					if u.failed {
						status = http.StatusForbidden // the SDK doesn't try this again
					}
					return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				go s.backupRoutine(ctx)
				time.Sleep(time.Duration(c.want[2])*time.Minute + time.Second)
				synctest.Wait()
				if !slices.Equal(starts, c.want) {
					t.Errorf("backups started after %v minutes, want %v", starts, c.want)
				}
				cancel()
				synctest.Wait()
				if n := strings.Count(output.String(), "next_backup="); n != c.waits {
					t.Errorf("the log says %d times that the next one waits, want %d:\n%s", n, c.waits, output.String())
				}
			})
		})
	}
}

func TestBackupRejectedThenRetried(t *testing.T) {
	isolateAWSEnv(t)
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	const old = "2020-01-02T12:34:56Z"
	if err := os.WriteFile("last-backup.txt", []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	requests := make(chan []byte, 4)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		requests <- data
		switch len(requests) {
		case 1:
			w.WriteHeader(http.StatusForbidden)
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer endpoint.Close()
	s.s3Config = &S3Config{BackupsEnabled: true, Endpoint: endpoint.URL, Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
	s.doBackup(t.Context())
	if marker, err := os.ReadFile("last-backup.txt"); err != nil || string(marker) != old {
		t.Fatalf("rejected backup changed timestamp: %q, %v", marker, err)
	}
	if files, err := os.ReadDir(tmp); err != nil || len(files) != 0 {
		t.Fatalf("temporary files after rejection: %v, %v", files, err)
	}
	s.doBackup(t.Context())
	if len(requests) != 3 {
		t.Fatalf("got %d requests, want one rejection and two attempts", len(requests))
	}
	<-requests
	if first, retry := <-requests, <-requests; len(first) == 0 || !bytes.Equal(first, retry) {
		t.Error("retry did not send the same snapshot")
	}
	if marker, err := os.ReadFile("last-backup.txt"); err != nil || string(marker) == old {
		t.Fatalf("successful retry did not advance timestamp: %q, %v", marker, err)
	}
}

func TestBackupStopsWaitingForDatabase(t *testing.T) {
	s := newTestServer(t)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	s.db.Client().Logger = gormlogger.New(log.New(&logs, "", 0), gormlogger.Config{LogLevel: gormlogger.Error})
	pool, err := s.db.Client().DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	conn, err := pool.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	before := pool.Stats().WaitCount
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.doBackup(ctx)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for pool.Stats().WaitCount == before {
		if time.Now().After(deadline) {
			t.Fatal("backup never waited for a connection")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("backup kept waiting for a connection after cancellation")
	}
	if !strings.Contains(logs.String(), "backup cancelled") {
		t.Errorf("missing cancellation log: %s", logs.String())
	}
	if strings.Contains(logs.String(), "VACUUM INTO") {
		t.Errorf("shutdown logged a database error: %s", logs.String())
	}
}

func TestServeWaitsForSnapshotCleanup(t *testing.T) {
	isolateAWSEnv(t)
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	s.echo = echo.New()
	entered := make(chan struct{})
	s.echo.GET("/drain", func(c echo.Context) error {
		close(entered)
		<-c.Request().Context().Done()
		return nil
	})
	s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("cancelled snapshot reached S3: %s %s", r.Method, r.URL.Path)
	}))
	defer endpoint.Close()
	s.s3Config = &S3Config{BackupsEnabled: true, Endpoint: endpoint.URL, Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	// SQLite can be finishing a disk sync when it receives the interrupt.
	// Hold the result of a real VACUUM past the HTTP shutdown deadline.
	started, release := make(chan struct{}), make(chan struct{})
	finish := sync.OnceFunc(func() { close(release) })
	defer finish()
	if err := watched(s.db.Client()).Callback().Raw().After("gorm:raw").Register("test:slow_snapshot", func(tx *gorm.DB) {
		if strings.HasPrefix(tx.Statement.SQL.String(), "VACUUM INTO") {
			close(started)
			<-release
		}
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("backup did not start")
	}
	disconnected := make(chan struct{})
	go func() {
		defer close(disconnected)
		if resp, err := http.Get("http://" + s.httpd.Addr + "/drain"); err == nil {
			resp.Body.Close()
			t.Error("unfinished request was not disconnected")
		}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("request did not reach handler")
	}
	cancel()
	select {
	case <-disconnected:
	case <-time.After(shutdownGracePeriod + time.Second):
		t.Fatal("snapshot blocked HTTP shutdown")
	}
	select {
	case err := <-done:
		t.Fatalf("Serve returned before snapshot cleanup: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	finish()
	select {
	case err := <-done:
		defer s.stopSpaceWorkers()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after snapshot cleanup")
	}
	if files, err := os.ReadDir(tmp); err != nil || len(files) != 0 {
		t.Fatalf("temporary files after Serve returned: %v, %v", files, err)
	}
}

func TestServeStopsBackup(t *testing.T) {
	isolateAWSEnv(t)
	for _, stop := range []string{"shutdown", "HTTP server stopped"} {
		t.Run(stop, func(t *testing.T) {
			t.Chdir(t.TempDir())
			s := newTestServer(t)
			s.echo = echo.New()
			s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			started, interrupted, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
				}
				close(started)
				select {
				case <-r.Context().Done():
					close(interrupted)
				case <-release:
					w.WriteHeader(http.StatusForbidden)
				}
			}))
			defer endpoint.Close()
			defer close(release)
			s.s3Config = &S3Config{BackupsEnabled: true, Endpoint: endpoint.URL, Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Serve(ctx) }()
			waitForStatus(t, "http://"+s.httpd.Addr+"/xrpc/_health", nil)
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("backup never reached S3")
			}

			var want error
			if stop == "shutdown" {
				cancel()
			} else {
				want = http.ErrServerClosed
				if err := s.httpd.Close(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-done:
				defer s.stopSpaceWorkers()
				if !errors.Is(err, want) {
					t.Fatalf("Serve returned %v, want %v", err, want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Serve hung waiting for S3")
			}
			if files, err := os.ReadDir(tmp); err != nil || len(files) != 0 {
				t.Errorf("temporary files after Serve returned: %v, %v", files, err)
			}
			select {
			case <-interrupted:
			case <-time.After(time.Second):
				t.Fatal("S3 upload outlived Serve")
			}
			if _, err := os.Stat("last-backup.txt"); !os.IsNotExist(err) {
				t.Fatalf("interrupted upload recorded a successful backup: %v", err)
			}
		})
	}
}
