package server

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/labstack/echo/v4"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
)

const (
	saysAnyVersion = "Any version can be started now"
	saysNotYet     = "don't start an older version now"
)

// Once after each start the log says that an older version can be started: when what was
// unfinished at the start is done. At the stop it says if there is something then.
func TestLogSaysWhenOlderVersionsCanStart(t *testing.T) {
	exec := func(t *testing.T, s *Server, sql string, args ...any) {
		t.Helper()
		if err := s.db.Client().Exec(sql, args...).Error; err != nil {
			t.Fatal(err)
		}
	}
	// A deleted account whose past events are left.
	deleted := func(t *testing.T, s *Server, did string) {
		for range 3 {
			if err := s.evtpersister.Persist(t.Context(), &firehose.Event{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: did}}); err != nil {
				t.Fatal(err)
			}
		}
		exec(t, s, "INSERT INTO account_deletions (did, created_at, events_before, events_only) SELECT ?, ?, MAX(seq) + 1, TRUE FROM event_records", did, time.Now())
	}
	// Its DID has no account. An older version removes the events.
	gone := func(t *testing.T, s *Server, _ string) { deleted(t, s, "did:plc:gone") }
	// Its DID has one again.
	back := deleted
	// Its rows are not all gone, and older versions may not know of each of them.
	cutOffDeletion := func(t *testing.T, s *Server, _ string) {
		deleted(t, s, "did:plc:halfgone")
		exec(t, s, "UPDATE account_deletions SET events_only = FALSE WHERE did = 'did:plc:halfgone'")
	}
	// An import that a stop cut off, after it had taken away some of the old records.
	cutOff := func(t *testing.T, s *Server, did string) {
		exec(t, s, "DELETE FROM records WHERE did = ? AND rkey < 'k005'", did)
		exec(t, s, "INSERT INTO unfinished_imports (did, switched) VALUES (?, FALSE)", did)
	}
	rows := func(t *testing.T, s *Server, did string) { mustPack(t, s, did, 8, false, 1) }

	for _, tt := range []struct {
		name          string
		before, while []func(*testing.T, *Server, string) // what is unfinished at the start, and what begins later
		never, notYet bool
		rows          int // of recent_blocks, left at the end
	}{
		{name: "nothing"},
		{name: "an import", before: []func(*testing.T, *Server, string){cutOff}},
		{name: "last blocks", before: []func(*testing.T, *Server, string){rows}},
		{name: "a damaged row that belongs to nobody", rows: 1, before: []func(*testing.T, *Server, string){func(t *testing.T, s *Server, _ string) {
			exec(t, s, "INSERT INTO recent_blocks (did, root, data) VALUES ('did:plc:nobody', ?, ?)", []byte{1}, []byte{2})
		}}},
		{name: "past events", before: []func(*testing.T, *Server, string){gone}},
		{name: "past events of an account that came back", before: []func(*testing.T, *Server, string){back}},
		{name: "a deletion", before: []func(*testing.T, *Server, string){cutOffDeletion}},
		{name: "all of it", before: []func(*testing.T, *Server, string){rows, cutOff, back, gone, cutOffDeletion}},
		{name: "an import that the stop cuts off", while: []func(*testing.T, *Server, string){cutOff}, notYet: true},
		{name: "a deletion that the stop cuts off", while: []func(*testing.T, *Server, string){cutOffDeletion}, notYet: true},
		{name: "a deletion before the stop", while: []func(*testing.T, *Server, string){gone}},
		{name: "a deletion before the stop, and the account came back", while: []func(*testing.T, *Server, string){back}, notYet: true},
		{name: "an import that can't be undone", before: []func(*testing.T, *Server, string){cutOff, func(t *testing.T, s *Server, did string) {
			exec(t, s, "DELETE FROM blocks WHERE did = ?", did)
		}}, never: true, notYet: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			s, did := busyRepo(t, 10)
			records := countRows(t, s, "SELECT COUNT(*) FROM records WHERE did = ?", did)
			for _, f := range tt.before {
				f(t, s, did)
			}
			log := &lockedBuffer{}
			s.logger = slog.New(slog.NewTextHandler(log, nil))
			s.echo = echo.New()
			s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			served := make(chan error, 1)
			go func() { served <- s.Serve(ctx) }()
			waitForStatus(t, "http://"+s.httpd.Addr+"/xrpc/_health", nil)
			said := func() bool { return strings.Contains(log.String(), saysAnyVersion) }
			for start := time.Now(); !said() && !(tt.never && time.Since(start) > time.Second); time.Sleep(5 * time.Millisecond) {
				if time.Since(start) > 20*time.Second {
					t.Fatalf("it never says it:\n%s", log)
				}
			}
			if said() == tt.never {
				t.Errorf("it says it: %v\n%s", said(), log)
			}
			if !tt.never {
				if n := countRows(t, s, "SELECT (SELECT COUNT(*) FROM unfinished_imports) + (SELECT COUNT(*) FROM recent_blocks) + (SELECT COUNT(*) FROM account_deletions WHERE did = ? OR NOT events_only)", did); n != tt.rows {
					t.Errorf("%d things are unfinished, want %d", n, tt.rows)
				}
				if n := countRows(t, s, "SELECT COUNT(*) FROM records WHERE did = ?", did); n != records {
					t.Errorf("the repo has %d of its %d records", n, records)
				}
				if n := countRows(t, s, "SELECT COUNT(*) FROM event_records WHERE did = ? AND type = ?", did, firehose.TypeIdentity); n != 0 {
					t.Errorf("%d events are left of the account that has come back", n)
				}
			}
			// With many events that takes long, and an older version can do it.
			if removed := strings.Index(log.String(), "removed the past events"); tt.name == "a deletion" && removed >= 0 && removed < strings.Index(log.String(), saysAnyVersion) {
				t.Errorf("it waits for the events of the deleted account\n%s", log)
			}
			for _, f := range tt.while {
				f(t, s, did)
			}
			if strings.Contains(log.String(), saysNotYet) {
				t.Error("it says that something is unfinished before the stop")
			}
			stop()
			if err := <-served; err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(log.String(), `level=WARN msg="`+saysNotYet); got != tt.notYet {
				t.Errorf("at the stop it says that something is unfinished: %v, want %v\n%s", got, tt.notYet, log)
			}
			if n := strings.Count(log.String(), saysAnyVersion); n > 1 {
				t.Errorf("it says it %d times", n)
			}
		})
	}
}

// Each job says it if it is the last, and only then. What begins after the start doesn't
// count, or a server on which somebody always deletes an account would never say it.
func TestSayWhenDone(t *testing.T) {
	s := newTestServer(t)
	log := &lockedBuffer{}
	s.logger = slog.New(slog.NewTextHandler(log, nil))
	exec := func(sql string) {
		t.Helper()
		if err := s.db.Client().Exec(sql).Error; err != nil {
			t.Fatal(err)
		}
	}
	want := func(when string, times int) {
		t.Helper()
		s.sayWhenDone(t.Context())
		if n := strings.Count(log.String(), saysAnyVersion); n != times {
			t.Fatalf("%s: it says it %d times, want %d\n%s", when, n, times, log)
		}
	}
	exec("INSERT INTO unfinished_imports (did, switched) VALUES ('did:plc:a', TRUE)")
	exec("INSERT INTO account_deletions (did, events_only) VALUES ('did:plc:b', FALSE)")
	want("before the start", 0)
	if err := s.noteUnfinished(t.Context()); err != nil {
		t.Fatal(err)
	}
	exec("INSERT INTO account_deletions (did, events_only) VALUES ('did:plc:later', FALSE)")
	want("nothing is done", 0)
	exec("DELETE FROM unfinished_imports")
	want("the import is done", 0)
	exec("UPDATE account_deletions SET events_only = TRUE WHERE did = 'did:plc:b'")
	want("the deletion is done too, but for the events", 0)
	s.noRecentBlocks.Store(true)
	want("all is done", 1)
	want("once more", 1)
}

// Each kind of unfinished work is found on both databases, and none where there is none.
func TestReadUnfinished(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		read := func() Unfinished {
			t.Helper()
			u, err := ReadUnfinished(t.Context(), mdb.gdb)
			if err != nil {
				t.Fatal(err)
			}
			return u
		}
		if u := read(); u.any() {
			t.Errorf("in an empty database: %+v", u)
		}
		for _, row := range []any{
			&models.UnfinishedImport{Did: "did:plc:a"}, &models.UnfinishedImport{Did: "did:plc:b", Switched: true},
			&models.AccountDeletion{Did: "did:plc:c", CreatedAt: time.Now()},
			&models.AccountDeletion{Did: "did:plc:events", CreatedAt: time.Now(), EventsOnly: true},
			&models.AccountDeletion{Did: "did:plc:back", CreatedAt: time.Now(), EventsOnly: true}, &models.Repo{Did: "did:plc:back"},
			&models.RecentBlocks{Did: "did:plc:d", Root: []byte{1}, Data: []byte{2}}, &models.RecentBlocks{Did: "did:plc:e", Root: []byte{1}, Data: []byte{2}},
		} {
			if err := mdb.gdb.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
		u := read()
		slices.Sort(u.Imports)
		slices.Sort(u.Deletions)
		if !slices.Equal(u.Imports, []string{"did:plc:a", "did:plc:b"}) || !slices.Equal(u.Deletions, []string{"did:plc:back", "did:plc:c"}) || !u.Blocks {
			t.Errorf("got %+v", u)
		}
		// Only older versions have used this one, and they finish their own deletions.
		if err := mdb.gdb.Migrator().DropColumn(&models.AccountDeletion{}, "EventsOnly"); err != nil {
			t.Fatal(err)
		}
		if u := read(); len(u.Deletions) != 0 || len(u.Imports) != 2 {
			t.Errorf("without the column, got %+v", u)
		}
	})
}
