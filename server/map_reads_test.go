package server

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/models"
)

type fakeMapper struct {
	err    error
	failed *func()
}

func (f fakeMapper) MapReads(_ context.Context, failed func()) error {
	*f.failed = failed
	return f.err
}

// TestMapReadsLogs: one line where the database can't be mapped, one for a page that can't
// be read, and none if all is well.
func TestMapReadsLogs(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&out, nil))
	var failed func()
	mapReads(t.Context(), logger, fakeMapper{nil, &failed})
	if out.Len() > 0 {
		t.Errorf("logged %s", &out)
	}
	failed()
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=ERROR") {
		t.Errorf("logged %s", got)
	}
	out.Reset()
	mapReads(t.Context(), logger, fakeMapper{syscall.ENODEV, &failed})
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=INFO") || !strings.Contains(got, `error="no such device"`) {
		t.Errorf("logged %s", got)
	}
}

// TestPreloadedIsMapped: once the server has read its file ahead, queries need no system
// call for a page, not even for the first time.
func TestPreloadedIsMapped(t *testing.T) {
	s := newTestServer(t)
	pool := s.db.Client().ConnPool.(*db.SQLitePool)
	if err := pool.MapReads(t.Context(), nil); err != nil {
		t.Skip(err)
	}
	const n = 2000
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
	s.preloadFile = func(context.Context, *sql.DB, db.Pace) (db.Preloaded, error) { return db.Preloaded{Done: true}, nil }
	s.preload(t.Context(), slog.New(slog.DiscardHandler), true, db.One)

	calls := func() int {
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
	before := calls()
	rows, err := s.db.ReadAll(t.Context(), sqliteread.NewQuery("SELECT value FROM blocks WHERE did = ?"), blocks[0].Did)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := 0
	for rows.Next() {
		got++
	}
	if made := calls() - before; got != n || made > n/20 {
		t.Errorf("%d system calls to read %d of %d rows", made, got, n)
	}
}
