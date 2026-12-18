package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// A server checkpoints its WAL long before a commit has to, and stops doing that before
// Serve returns. With synchronous=FULL it begins that when it knows that the disk is fast.
func TestServeCheckpointsBetweenCommits(t *testing.T) {
	t.Run("synchronous=NORMAL", func(t *testing.T) { testServeCheckpoints(t, false) })
	t.Run("synchronous=FULL", func(t *testing.T) { testServeCheckpoints(t, true) })
}

func testServeCheckpoints(t *testing.T, syncFull bool) {
	s := newTestServer(t)
	var path string
	if err := s.db.Client().Raw("SELECT file FROM pragma_database_list WHERE name = 'main'").Row().Scan(&path); err != nil {
		t.Fatal(err)
	}
	conn, err := gorm.Open(SQLiteDialector(path, syncFull), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	s.db = db.NewDB(conn)
	s.echo = echo.New()
	s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()

	if err := conn.Exec("CREATE TABLE big (v TEXT)").Error; err != nil {
		t.Fatal(err)
	}
	wal := func() (pages, copied int) {
		var busy int
		if err := conn.Raw("PRAGMA wal_checkpoint(NOOP)").Row().Scan(&busy, &pages, &copied); err != nil {
			t.Fatal(err)
		}
		return pages, copied
	}
	// One commit, above the routine's threshold and below the commits'.
	if err := conn.Exec("INSERT INTO big VALUES (?)", strings.Repeat("x", 4096*(db.CheckpointPages+500))).Error; err != nil {
		t.Fatal(err)
	}
	pages, copied := wal()
	if syncFull {
		time.Sleep(500 * time.Millisecond)
		if pages, copied = wal(); copied != 0 {
			t.Errorf("%d of %d pages were copied", copied, pages)
		}
		copied = pages
	}
	for deadline := time.Now().Add(20 * time.Second); copied < pages; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d pages of the WAL are in the database file", copied, pages)
		}
		pages, copied = wal()
	}
	if pages <= db.CheckpointPages || pages >= sqliteWalAutocheckpoint {
		t.Errorf("the WAL has %d pages: the test shows nothing", pages)
	}
	cancel()
	select {
	case err := <-done:
		defer s.stopSpaceWorkers()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(shutdownGracePeriod + 10*time.Second):
		t.Fatal("Serve did not return")
	}
}

// The log says what is wrong and how large the WAL is.
func TestLogCheckpointFailure(t *testing.T) {
	conn, err := gorm.Open(SQLiteDialector(filepath.Join(t.TempDir(), "a.db"), false), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"PRAGMA journal_mode = WAL", "CREATE TABLE big (v TEXT)", "INSERT INTO big VALUES (hex(zeroblob(2500000)))"} {
		if err := conn.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	logCheckpointFailure(t.Context(), slog.New(slog.NewJSONHandler(&out, nil)), conn.ConnPool.(*db.SQLitePool), errors.New("database or disk is full"))
	var got struct {
		Level, Msg, Error, RetryIn string
		WalMB, NotCopiedMB         int
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Level != "ERROR" || got.Error != "database or disk is full" || got.RetryIn != "1m0s" || got.WalMB != 5 || got.NotCopiedMB != 5 || !strings.Contains(got.Msg, "keeps growing") {
		t.Errorf("logged %s", out.Bytes())
	}
}

type fakeWALSyncer struct {
	wal    string
	beside bool
	err    error
}

func (f fakeWALSyncer) WALToSync(context.Context) (string, bool, error) { return f.wal, f.beside, nil }
func (f fakeWALSyncer) KeepSynced(context.Context, string) error        { return f.err }

// The log says once who has the disk write the WAL, and it has an error if that fails.
func TestKeepWALSyncedLogs(t *testing.T) {
	broken := errors.New("input/output error")
	for name, c := range map[string]struct {
		pool fakeWALSyncer
		want []string
	}{
		"every commit does": {fakeWALSyncer{"", false, broken}, nil},
		"the system does":   {fakeWALSyncer{"a.db-wal", false, broken}, []string{"INFO the system decides"}},
		"cocoon does":       {fakeWALSyncer{"a.db-wal", true, nil}, []string{"INFO the disk stores"}},
		"cocoon can't":      {fakeWALSyncer{"a.db-wal", true, broken}, []string{"INFO the disk stores", "ERROR could not have the disk write", "ERROR could not have the disk write"}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), checkpointRetry+time.Second)
				defer cancel()
				var out bytes.Buffer
				keepWALSynced(ctx, slog.New(slog.NewJSONHandler(&out, nil)), c.pool)
				lines := json.NewDecoder(&out)
				for _, want := range c.want {
					var got struct{ Level, Msg, Error, RetryIn string }
					if err := lines.Decode(&got); err != nil {
						t.Fatalf("no %q: %v", want, err)
					}
					if !strings.HasPrefix(got.Level+" "+got.Msg, want) || got.Level == "ERROR" && (got.Error != broken.Error() || got.RetryIn != "1m0s") {
						t.Errorf("logged %+v, want %q", got, want)
					}
				}
				if lines.More() {
					t.Error("logged more")
				}
			})
		})
	}
}
