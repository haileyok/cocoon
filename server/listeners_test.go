package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func TestParseListenAddr(t *testing.T) {
	tests := []struct {
		name        string
		addr        string
		wantNetwork string
		wantAddr    string
		wantErr     string
	}{
		{name: "tcp address", addr: ":8080", wantNetwork: "tcp", wantAddr: ":8080"},
		{name: "loopback tcp address", addr: "127.0.0.1:0", wantNetwork: "tcp", wantAddr: "127.0.0.1:0"},
		{name: "unix address", addr: "unix:/run/cocoon/cocoon.sock", wantNetwork: "unix", wantAddr: "/run/cocoon/cocoon.sock"},
		{name: "empty unix path", addr: "unix:", wantErr: "unix socket path must not be empty"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			network, addr, err := parseListenAddr(tt.addr)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseListenAddr(%q) error = %v, want %q", tt.addr, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseListenAddr(%q): %v", tt.addr, err)
			}
			if network != tt.wantNetwork || addr != tt.wantAddr {
				t.Fatalf("parseListenAddr(%q) = (%q, %q), want (%q, %q)", tt.addr, network, addr, tt.wantNetwork, tt.wantAddr)
			}
		})
	}
}

func TestServeListenerServesUnixHTTP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cocoon.sock")

	ln, err := serveListener(context.Background(), "unix:"+path)
	if err != nil {
		t.Fatalf("listen on unix socket: %v", err)
	}

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}

	go func() { _ = srv.Serve(ln) }()
	defer srv.Close() //nolint:errcheck // test cleanup

	resp, err := unixHTTPClient(path).Get("http://unix/xrpc/_health")
	if err != nil {
		t.Fatalf("get over unix socket: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

func TestServeListenerReplacesStaleSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cocoon.sock")

	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("create stale socket: %v", err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatalf("close stale socket: %v", err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("stale socket disappeared: %v", err)
	}

	ln, err := serveListener(context.Background(), "unix:"+path)
	if err != nil {
		t.Fatalf("listen after unclean shutdown: %v", err)
	}
	defer ln.Close() //nolint:errcheck // test cleanup
}

func TestServeListenerRejectsLiveSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cocoon.sock")

	live, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen on unix socket: %v", err)
	}
	defer live.Close() //nolint:errcheck // test cleanup

	ln, err := serveListener(context.Background(), "unix:"+path)
	if err == nil {
		ln.Close() //nolint:errcheck // test cleanup
		t.Fatal("expected an error for a socket that is already in use")
	}
	if !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("error = %q, want it to mention the socket is in use", err)
	}

	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("live socket was unlinked: %v", err)
	}
	conn.Close() //nolint:errcheck // test cleanup
}

func TestServeListenerKeepsSocketWhenProbeIsInconclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cocoon.sock")

	live, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen on unix socket: %v", err)
	}
	defer live.Close() //nolint:errcheck // test cleanup

	// A timeout or permission error doesn't show the socket is stale; only a
	// refused connection does.
	for _, probeErr := range []error{os.ErrDeadlineExceeded, os.ErrPermission} {
		dial := func(string) error { return &net.OpError{Op: "dial", Net: "unix", Err: probeErr} }
		ln, err := listenUnix(context.Background(), path, dial)
		if err == nil {
			ln.Close() //nolint:errcheck // test cleanup
			t.Fatalf("%v: expected an error for an inconclusive probe", probeErr)
		}
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatalf("%v: live socket was unlinked: %v", probeErr, err)
		}
		conn.Close() //nolint:errcheck // test cleanup
	}
}

type failingListener struct{ net.Listener }

func (failingListener) Accept() (net.Conn, error) { return nil, errors.New("accept exploded") }

func TestServeCancelledStartup(t *testing.T) {
	for _, stage := range []string{"indexing", "listen", "listen failure during cancellation"} {
		t.Run(stage, func(t *testing.T) {
			s := newTestServer(t)
			s.echo = echo.New()
			s.httpd = &http.Server{Addr: "127.0.0.1:0"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			listenErr := errors.New("listen failed independently of cancellation")
			if stage == "indexing" {
				cancel()
			}
			s.listen = func(context.Context, string) (net.Listener, error) {
				if stage == "indexing" {
					t.Error("attempted to listen after indexing was cancelled")
				}
				cancel()
				if stage == "listen failure during cancellation" {
					return nil, listenErr
				}
				return nil, ctx.Err()
			}
			err := s.Serve(ctx)
			if stage == "listen failure during cancellation" {
				if !errors.Is(err, listenErr) {
					t.Fatalf("cancellation hid an independent startup failure: %v", err)
				}
			} else if err != nil {
				t.Fatalf("routine stop during %s reported a startup failure: %v", stage, err)
			}
		})
	}
}

func TestServeIndexingTransactionFailure(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancelled=%t", cancelled), func(t *testing.T) {
			s := newTestServer(t)
			s.echo = echo.New()
			s.httpd = &http.Server{Addr: "127.0.0.1:0"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			// database/sql may report ErrTxDone instead of context.Canceled
			// when cancellation rolls back a transaction before its commit.
			if err := watched(s.db.Client()).Callback().Row().Before("gorm:row").Register("test_index_transaction_failure", func(tx *gorm.DB) {
				if tx.Statement.SQL.String() == olderWritesQuery {
					if cancelled {
						cancel()
					}
					tx.AddError(fmt.Errorf("index transaction: %w", sql.ErrTxDone))
				}
			}); err != nil {
				t.Fatal(err)
			}
			s.listen = func(context.Context, string) (net.Listener, error) {
				t.Error("attempted to listen after interrupted indexing")
				return nil, errors.New("unexpected listener")
			}
			err := s.Serve(ctx)
			if cancelled && err != nil {
				t.Fatalf("cancelled transaction reported a startup failure: %v", err)
			}
			if !cancelled && !errors.Is(err, sql.ErrTxDone) {
				t.Fatalf("uncancelled transaction failure was hidden: %v", err)
			}
		})
	}
}

func TestServeRefusesIncompleteBlobIndex(t *testing.T) {
	s := newTestServer(t)
	s.echo = echo.New()
	account := s.createTestAccount(t, "bad-index.pds.test")
	if err := s.db.Client().Create(&models.Record{Did: account.Did, Nsid: "app.bsky.feed.post", Rkey: "bad", Cid: "invalid", Value: []byte{0xff}}).Error; err != nil {
		t.Fatal(err)
	}
	s.httpd = &http.Server{Addr: "127.0.0.1:0"}
	s.listen = func(context.Context, string) (net.Listener, error) {
		t.Error("opened listener after incomplete index migration")
		return nil, errors.New("unexpected listener")
	}
	if err := s.Serve(context.Background()); err == nil || !strings.Contains(err.Error(), account.Did) {
		t.Fatalf("startup error should identify the malformed account: %v", err)
	}
}

func TestServeContinuesAfterUnrelatedMigrationFailure(t *testing.T) {
	s := newTestServer(t)
	s.echo = echo.New()
	// A view blocks this unrelated table's migration, without preventing
	// the blob index from being completed before the listener opens.
	for _, statement := range []string{"DROP TABLE reserved_keys", "CREATE VIEW reserved_keys AS SELECT 'test' AS did"} {
		if err := s.db.Client().Exec(statement).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Migrate(context.Background()); err == nil {
		t.Fatal("fixture must fail schema migration")
	}
	s.httpd = &http.Server{Addr: "127.0.0.1:0"}
	want := errors.New("listener reached")
	s.listen = func(context.Context, string) (net.Listener, error) { return nil, want }
	if err := s.Serve(context.Background()); !errors.Is(err, want) {
		t.Fatalf("unrelated migration failure prevented listening: %v", err)
	}
}

func TestServeReturnsHTTPServerFailure(t *testing.T) {
	s := newTestServer(t)
	s.echo = echo.New()
	s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
	s.listen = func(ctx context.Context, addr string) (net.Listener, error) {
		ln, err := serveListener(ctx, addr)
		if err != nil {
			return nil, err
		}
		return failingListener{ln}, nil
	}

	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background()) }()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "accept exploded") {
			t.Fatalf("Serve returned %v, want the HTTP server's error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve kept running after the HTTP server failed")
	}

	// What it started must not use the database any more. The stack names
	// this test's server, since others may be serving at the same time.
	stacks := make([]byte, 1<<20)
	stacks = stacks[:runtime.Stack(stacks, true)]
	for _, routine := range []string{"backupRoutine", "oauthTokenCleanupRoutine", "authorizationRequestCleanupRoutine", "accountCleanupRoutine", "accountDeletionRoutine"} {
		if running := fmt.Sprintf("(*Server).%s(%p", routine, s); bytes.Contains(stacks, []byte(running)) {
			t.Errorf("Serve returned while %s was running", routine)
		}
	}
}

func TestServeListenerRefusesRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cocoon.sock")
	if err := os.WriteFile(path, []byte("not a socket"), 0600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	ln, err := serveListener(context.Background(), "unix:"+path)
	if err == nil {
		ln.Close() //nolint:errcheck // test cleanup
		t.Fatal("expected an error for a regular file at the socket path")
	}
	if !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("error = %q, want it to mention the non-socket path", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("existing file was removed: %v", err)
	}
}

func TestServeAddr(t *testing.T) {
	tests := []struct {
		name string
		unix bool
	}{
		{name: "tcp address"},
		{name: "unix address", unix: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := reserveTCPAddr(t)
			url := "http://" + addr + "/xrpc/_health"
			var client *http.Client

			if tt.unix {
				addr = "unix:" + filepath.Join(t.TempDir(), "cocoon.sock")
				client = unixHTTPClient(strings.TrimPrefix(addr, "unix:"))
				url = "http://unix/xrpc/_health"
			}

			s := newTestServer(t)
			s.echo = echo.New()
			s.httpd = &http.Server{Addr: addr, Handler: s.echo}

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- s.Serve(ctx) }()

			waitForStatus(t, url, client)

			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Serve returned an error: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Serve did not shut down")
			}

			if tt.unix {
				if _, err := os.Lstat(strings.TrimPrefix(addr, "unix:")); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("unix socket still exists after shutdown: %v", err)
				}
			}
		})
	}
}

func TestNewValidatesAddr(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		wantErr string
	}{
		{name: "missing address", addr: "", wantErr: "addr must be set"},
		{name: "unix address without a path", addr: "unix:", wantErr: "unix socket path must not be empty"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(&Args{Addr: tt.addr})
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("New error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestServeDrainsRequests(t *testing.T) {
	for _, finish := range []bool{true, false} {
		t.Run(fmt.Sprintf("finishes=%t", finish), func(t *testing.T) {
			s := newTestServer(t)
			s.echo = echo.New()
			entered := make(chan struct{})
			release := make(chan struct{})
			exited := make(chan struct{})
			s.echo.GET("/drain", func(c echo.Context) error {
				close(entered)
				defer close(exited)
				<-release
				return c.String(http.StatusOK, "finished")
			})
			s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Serve(ctx) }()
			base := "http://" + s.httpd.Addr
			waitForStatus(t, base+"/xrpc/_health", nil)
			response := make(chan string, 1)
			go func() {
				resp, err := http.Get(base + "/drain")
				if err != nil {
					response <- err.Error()
					return
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(resp.Body)
				response <- string(body)
			}()
			<-entered
			start := time.Now()
			cancel()
			if finish {
				// Keep the request active after cancellation, then let it finish
				// well inside the reference PDS's one-second HTTP grace.
				time.Sleep(100 * time.Millisecond)
				close(release)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Serve: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Error("shutdown exceeded its one-second grace")
				_ = s.httpd.Close()
			}
			if !finish {
				close(release)
				if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
					t.Errorf("request interrupted after %s, before the one-second grace", elapsed)
				}
			}
			<-exited
			result := <-response
			if finish && result != "finished" {
				t.Errorf("in-flight response = %q, want finished", result)
			}
			if !finish && result == "finished" {
				t.Error("request beyond the deadline was not disconnected")
			}
			// Straggling handlers and workers may still use the database.
			db, _ := s.db.Client().DB()
			if err := db.Ping(); err != nil {
				t.Errorf("shutdown closed the database: %v", err)
			}
			s.stopSpaceWorkers()
		})
	}
}

func TestServeWaitsForSpaceJobs(t *testing.T) {
	s := newTestServer(t)
	s.echo = echo.New()
	s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	waitForStatus(t, "http://"+s.httpd.Addr+"/xrpc/_health", nil)

	// Stands in for a fan-out of deletion or expiry notices, which are
	// committed before they are sent and so cannot be recovered on restart.
	release := make(chan struct{})
	s.goSpace(func(context.Context) { <-release })
	cancel()

	select {
	case err := <-done:
		close(release)
		t.Fatalf("Serve returned (%v) while a space job was running", err)
	case <-time.After(shutdownGracePeriod + 500*time.Millisecond):
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after the space job finished")
	}
	s.stopSpaceWorkers()
}

// Handlers can outlive the HTTP drain and reserve Spaces jobs while shutdown
// waits for them. Each reservation is either refused or run or released
// before the drain returns.
func TestDrainSpaceJobsBoundary(t *testing.T) {
	for range 500 {
		var s Server
		var accepted, finished, refused atomic.Int64
		var submitters sync.WaitGroup
		start := make(chan struct{})
		for i := range 50 {
			submitters.Add(1)
			go func() {
				defer submitters.Done()
				<-start
				job := s.reserveSpaceJob()
				if job == nil {
					refused.Add(1)
					return
				}
				accepted.Add(1)
				if i%2 == 0 {
					finished.Add(1)
					job.release()
					return
				}
				job.run(func(context.Context) { finished.Add(1) })
			}()
		}
		close(start)
		s.drainSpaceJobs()
		finishedAtDrain := finished.Load()
		submitters.Wait()
		if finishedAtDrain != accepted.Load() {
			t.Fatalf("drain returned with %d of %d reserved jobs finished", finishedAtDrain, accepted.Load())
		}
		if got := accepted.Load() + refused.Load(); got != 50 {
			t.Fatalf("%d reservations accounted for, want 50", got)
		}
	}
}

func unixHTTPClient(path string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", path)
			},
		},
	}
}

func reserveTCPAddr(t *testing.T) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve tcp address: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close reserved listener: %v", err)
	}

	return addr
}

func waitForStatus(t *testing.T, url string, client *http.Client) {
	t.Helper()

	if client == nil {
		client = http.DefaultClient
	}

	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close() //nolint:errcheck // test cleanup
			if resp.StatusCode == http.StatusOK {
				return
			}
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(10 * time.Millisecond)
	}

	t.Fatalf("%s never became ready: %v", url, lastErr)
}
