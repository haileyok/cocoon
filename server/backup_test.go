package server

import (
	"bytes"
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
	"time"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func TestBackupRestore(t *testing.T) {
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
		} else if info, err := files[0].Info(); err != nil || info.Mode().Perm() != 0600 {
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

func TestBackupStopsWaitingForDatabase(t *testing.T) {
	s := newTestServer(t)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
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
}

func TestServeWaitsForSnapshotCleanup(t *testing.T) {
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	s.echo = echo.New()
	s.httpd = &http.Server{Addr: "127.0.0.1:0", Handler: s.echo}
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
	if err := s.db.Client().Callback().Raw().After("gorm:raw").Register("test:slow_snapshot", func(tx *gorm.DB) {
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
		close(release)
		t.Fatal("backup did not start")
	}
	cancel()
	select {
	case err := <-done:
		close(release)
		t.Fatalf("Serve returned before snapshot cleanup: %v", err)
	case <-time.After(shutdownGracePeriod + 200*time.Millisecond):
	}
	close(release)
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
