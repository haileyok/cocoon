package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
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
	err   error
	ended *func(error)
}

func (f fakeMapper) MapReads(_ context.Context, ended func(error)) error {
	*f.ended = ended
	return f.err
}

// TestMapReadsLogs: one line where the database can't be mapped, one when the mapping is
// over, and none otherwise. That it isn't in memory at the start says the line about that.
func TestMapReadsLogs(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&out, nil))
	var ended func(error)
	check := func(did bool, want ...string) {
		t.Helper()
		got := out.String()
		out.Reset()
		if lines := strings.Count(got, "\n"); did && lines != 1 || !did && lines != 0 {
			t.Errorf("logged %s", got)
		}
		for _, s := range want {
			if !strings.Contains(got, s) {
				t.Errorf("logged %s without %s", got, s)
			}
		}
	}
	if !mapReads(t.Context(), logger, fakeMapper{nil, &ended}) {
		t.Error("not mapped")
	}
	check(false)
	ended(sqliteread.ErrPage)
	check(true, "level=ERROR")
	ended(sqliteread.ErrNotInMemory)
	check(true, "level=INFO")
	if mapReads(t.Context(), logger, fakeMapper{sqliteread.ErrNotInMemory, &ended}) {
		t.Error("mapped")
	}
	check(false)
	if mapReads(t.Context(), logger, fakeMapper{syscall.ENODEV, &ended}) {
		t.Error("mapped")
	}
	check(true, "level=INFO", `error="no such device"`)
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
		s.preload(t.Context(), slog.New(slog.NewTextHandler(&out, nil)), !c.later, db.One)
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
