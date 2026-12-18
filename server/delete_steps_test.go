package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
	"gorm.io/gorm"
)

// TestDeleteInSteps checks that a step is as large as fits into its time, that
// others can write in between, and that what was deleted is counted whatever
// ends it.
func TestDeleteInSteps(t *testing.T) {
	s := newTestServer(t)
	// steps deletes left rows of which each takes as long as perRow, and returns
	// how many each step was allowed.
	steps := func(ctx context.Context, left, limit int, perRow time.Duration, after func(sizes []int) error) ([]int, int64, error) {
		var sizes []int
		n, err := deleteInSteps(ctx, s.db, limit, func(tx *db.DB, n int) (int64, error) {
			sizes = append(sizes, n)
			if err := after(sizes); err != nil {
				return 0, err
			}
			n = min(n, left)
			left -= n
			time.Sleep(time.Duration(n) * perRow)
			return int64(n), nil
		})
		return sizes, n, err
	}
	nothing := func([]int) error { return nil }

	sizes, n, err := steps(t.Context(), 5000, 1000, 0, nothing)
	if err != nil || n != 5000 || slices.Max(sizes) != 1000 {
		t.Errorf("fast rows: %d deleted in steps of %v, error %v; want 5000, up to 1000 at a time", n, sizes, err)
	}
	// deleteStepTime is four of these.
	sizes, n, err = steps(t.Context(), 30, 1000, deleteStepTime/4, nothing)
	if err != nil || n != 30 || slices.Max(sizes) > 4 {
		t.Errorf("slow rows: %d deleted in steps of %v, error %v; want 30, at most 4 at a time", n, sizes, err)
	}
	sizes, n, err = steps(t.Context(), 3, 1000, 2*deleteStepTime, nothing)
	if err != nil || n != 3 || slices.Max(sizes) != 1 {
		t.Errorf("very slow rows: %d deleted in steps of %v, error %v; want 3, one at a time", n, sizes, err)
	}
	if sizes, n, err = steps(t.Context(), 0, 1000, 0, nothing); err != nil || n != 0 || len(sizes) != 1 {
		t.Errorf("no rows: %d deleted in steps of %v, error %v", n, sizes, err)
	}

	// Between steps the others have as much time as the step took.
	var began, ended time.Time
	if _, err := deleteInSteps(t.Context(), s.db, 1, func(tx *db.DB, n int) (int64, error) {
		if !began.IsZero() {
			if pause, took := time.Since(ended), ended.Sub(began); pause < took {
				t.Errorf("a pause of %v after a step of %v", pause, took)
			}
			return 0, nil
		}
		began = time.Now()
		time.Sleep(30 * time.Millisecond)
		ended = time.Now()
		return 1, nil
	}); err != nil {
		t.Fatal(err)
	}

	// A step that had to wait for its turn isn't smaller for it.
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := s.db.Transaction(t.Context(), func(*db.DB) error { time.Sleep(2 * deleteStepTime); return nil }); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	sizes, _, err = steps(t.Context(), 500, 100, 0, nothing)
	close(stop)
	<-stopped
	if err != nil || slices.Max(sizes) != 100 {
		t.Errorf("beside a busy writer: steps of %v, error %v; want up to 100 rows", sizes, err)
	}

	broken := errors.New("broken")
	if _, n, err = steps(t.Context(), 100, 1000, 0, func(sizes []int) error {
		if len(sizes) == 3 {
			return broken
		}
		return nil
	}); !errors.Is(err, broken) || n != 3 {
		t.Errorf("%d deleted and error %v; want the 3 of the first two steps, and the error of the third", n, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, n, err = steps(ctx, 100, 1000, 0, func(sizes []int) error {
		if len(sizes) == 3 {
			cancel()
		}
		return nil
	}); !errors.Is(err, context.Canceled) && !errors.Is(err, sql.ErrTxDone) || n > 7 {
		// ErrTxDone: database/sql had rolled the step back before it was to be
		// committed.
		t.Errorf("%d deleted and error %v after the context ended in the third step", n, err)
	}

	// Someone who asks to write during a step does so before the next one.
	if err := s.db.Exec(t.Context(), "CREATE TABLE turns (id INTEGER PRIMARY KEY, who TEXT)", nil).Error; err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	if _, err := deleteInSteps(t.Context(), s.db, 1, func(tx *db.DB, n int) (int64, error) {
		var count int64
		if err := tx.Exec(t.Context(), "INSERT INTO turns (who) VALUES ('step')", nil).Error; err != nil {
			return 0, err
		}
		if err := tx.Raw(t.Context(), "SELECT COUNT(*) FROM turns", nil).Scan(&count).Error; err != nil {
			return 0, err
		}
		if count == 1 {
			go func() { wrote <- s.db.Exec(t.Context(), "INSERT INTO turns (who) VALUES ('other')", nil).Error }()
			time.Sleep(20 * time.Millisecond)
		}
		return min(1, 5-count), nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	var who []string
	if err := s.db.Raw(t.Context(), "SELECT who FROM turns ORDER BY id", nil).Scan(&who).Error; err != nil {
		t.Fatal(err)
	}
	if len(who) < 3 || who[1] != "other" {
		t.Errorf("wrote in the order %v, want the other right after the first step", who)
	}
}

// TestPruneOauthTokensModel compares pruneOauthTokens with the three
// statements that it replaced, which went through everything at once.
func TestPruneOauthTokensModel(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		mdb := signupDBs(t, backend)()
		s := &Server{db: db.NewDB(mdb.gdb), logger: discardLogger()}
		now := time.Now().UTC().Truncate(time.Millisecond)
		const accounts = 20
		for i := range accounts {
			if err := s.db.Exec(t.Context(), "INSERT INTO repos (did, session_version) VALUES (?, ?)", nil, fmt.Sprintf("did:plc:%d", i), rand.IntN(3)).Error; err != nil {
				t.Fatal(err)
			}
		}
		for round := range 8 {
			for _, table := range []string{"oauth_tokens", "oauth_used_refresh_tokens"} {
				if err := s.db.Exec(t.Context(), "DELETE FROM "+table, nil).Error; err != nil {
					t.Fatal(err)
				}
			}
			// IDs with gaps, over several ranges, and in some rounds only one of
			// the tables has the lowest or the highest.
			first := int64(1 + rand.IntN(3*oauthPruneIDs))
			ids := map[int64]bool{}
			for range rand.IntN(400) {
				ids[first+rand.Int64N(4*oauthPruneIDs)] = true
			}
			// In even rounds the lowest and the highest ID, which begin a range,
			// have either a session to delete or used tokens, not both.
			last := first + 5*oauthPruneIDs
			edge := func(id int64) bool { return round%2 == 0 && (id == first || id == last) }
			if round%2 == 0 {
				ids[first], ids[first+oauthPruneIDs-1], ids[first+oauthPruneIDs], ids[last] = true, true, true, true
			}
			day := 24 * time.Hour
			for _, id := range slices.Sorted(maps.Keys(ids)) {
				if onlyUsed := edge(id) && round%4 == 0; !onlyUsed && (edge(id) || rand.IntN(3) > 0) {
					created, updated := now.Add(-time.Duration(rand.IntN(100))*day), now.Add(-time.Duration(rand.IntN(80))*day)
					kind := rand.IntN(5)
					if edge(id) {
						kind = 0
					}
					switch kind {
					case 0:
						created = now.Add(-maxOauthSessionLifetime + time.Duration(rand.IntN(3)-2)*time.Second)
					case 1:
						updated = now.Add(-maxOauthRefreshLifetime + time.Duration(rand.IntN(3)-1)*time.Second)
					}
					insertOauthToken(t, s, provider.OauthToken{
						Model: gorm.Model{ID: uint(id), CreatedAt: created, UpdatedAt: updated}, ClientId: "c",
						Sub: fmt.Sprintf("did:plc:%d", rand.IntN(accounts+2)), SessionVersion: rand.Int64N(3),
					})
				}
				used := rand.IntN(4)
				if edge(id) {
					used = (round/2 + 1) % 2
				}
				for i := range used {
					if err := s.db.Create(t.Context(), &provider.OauthUsedRefreshToken{TokenHash: fmt.Sprintf("%d-%d-%d", round, id, i), OauthTokenID: uint(id)}, nil).Error; err != nil {
						t.Fatal(err)
					}
				}
			}
			state := func(d *db.DB) (sessions []int64, used []string) {
				if err := errors.Join(d.Raw(t.Context(), "SELECT id FROM oauth_tokens ORDER BY id", nil).Scan(&sessions).Error,
					d.Raw(t.Context(), "SELECT token_hash FROM oauth_used_refresh_tokens", nil).Scan(&used).Error); err != nil {
					t.Fatal(err)
				}
				slices.Sort(used)
				return sessions, used
			}
			before, _ := state(s.db)
			var wantSessions []int64
			var wantUsed []string
			rollback := errors.New("rollback")
			if err := s.db.Transaction(t.Context(), func(tx *db.DB) error {
				for _, stmt := range []struct {
					sql  string
					args []any
				}{
					{"DELETE FROM oauth_tokens WHERE created_at < ? OR updated_at < ?", []any{now.Add(-maxOauthSessionLifetime), now.Add(-maxOauthRefreshLifetime)}},
					{sql: "DELETE FROM oauth_tokens WHERE session_version < (SELECT r.session_version FROM repos r WHERE r.did = oauth_tokens.sub)"},
					{sql: "DELETE FROM oauth_used_refresh_tokens WHERE NOT EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.id = oauth_used_refresh_tokens.oauth_token_id)"},
				} {
					if err := tx.Exec(t.Context(), stmt.sql, nil, stmt.args...).Error; err != nil {
						return err
					}
				}
				wantSessions, wantUsed = state(tx)
				return rollback
			}); !errors.Is(err, rollback) {
				t.Fatal(err)
			}

			n, err := s.pruneOauthTokens(t.Context(), now)
			if err != nil {
				t.Fatal(err)
			}
			sessions, used := state(s.db)
			if !slices.Equal(sessions, wantSessions) || !slices.Equal(used, wantUsed) || n != int64(len(before)-len(wantSessions)) {
				t.Fatalf("round %d: says it deleted %d of %d sessions; %d and %d used tokens are left, want %d and %d",
					round, n, len(before), len(sessions), len(used), len(wantSessions), len(wantUsed))
			}
		}
	})
}

// TestPruneOauthTokensChecksAgain lets a session come to life between the look
// without the lock and the step that deletes. It must stay, and so must its used
// refresh tokens, or a replay of them would go unnoticed.
func TestPruneOauthTokensChecksAgain(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		mdb := signupDBs(t, backend)()
		s := &Server{db: db.NewDB(mdb.gdb), logger: discardLogger()}
		now := time.Now().UTC().Truncate(time.Millisecond)
		old := gorm.Model{CreatedAt: now.Add(-maxOauthRefreshLifetime - time.Hour), UpdatedAt: now.Add(-maxOauthRefreshLifetime - time.Second)}
		used := func(hash string, id uint) {
			if err := s.db.Create(t.Context(), &provider.OauthUsedRefreshToken{TokenHash: hash, OauthTokenID: id}, nil).Error; err != nil {
				t.Error(err)
			}
		}
		dead := insertOauthToken(t, s, provider.OauthToken{Model: old, Sub: "did:plc:a", ClientId: "c"})
		refreshed := insertOauthToken(t, s, provider.OauthToken{Model: old, Sub: "did:plc:a", ClientId: "c"})
		returns := refreshed.ID + 1
		used("dead", dead.ID)
		used("refreshed", refreshed.ID)
		used("returns", returns)
		used("gone", returns+1)

		var looks []string
		between := func(tx *gorm.DB) {
			switch sql := tx.Statement.SQL.String(); {
			case strings.Contains(sql, " UNION SELECT id FROM oauth_tokens"):
				looks = append(looks, "sessions")
				if err := s.db.Exec(t.Context(), "UPDATE oauth_tokens SET updated_at = ? WHERE id = ?", nil, now, refreshed.ID).Error; err != nil {
					t.Error(err)
				}
			case strings.Contains(sql, "EXCEPT SELECT id FROM oauth_tokens"):
				looks = append(looks, "used tokens")
				insertOauthToken(t, s, provider.OauthToken{Model: gorm.Model{ID: returns, CreatedAt: now, UpdatedAt: now}, Sub: "did:plc:a", ClientId: "c"})
			}
		}
		if err := watched(mdb.gdb).Callback().Row().After("gorm:row").Register("test:between", between); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = watched(mdb.gdb).Callback().Row().Remove("test:between") })
		if n, err := s.pruneOauthTokens(t.Context(), now); err != nil || n != 1 {
			t.Errorf("deleted %d sessions, error %v; want the dead one", n, err)
		}
		if !slices.Equal(looks, []string{"sessions", "used tokens"}) {
			t.Fatalf("the test saw %v, want one look at each table", looks)
		}
		var sessions []uint
		var hashes []string
		if err := errors.Join(s.db.Raw(t.Context(), "SELECT id FROM oauth_tokens ORDER BY id", nil).Scan(&sessions).Error,
			s.db.Raw(t.Context(), "SELECT token_hash FROM oauth_used_refresh_tokens ORDER BY token_hash", nil).Scan(&hashes).Error); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(sessions, []uint{refreshed.ID, returns}) || !slices.Equal(hashes, []string{"refreshed", "returns"}) {
			t.Errorf("left are the sessions %v and the used tokens %v, want %v and [refreshed returns]", sessions, hashes, []uint{refreshed.ID, returns})
		}
	})
}

// TestPruneOauthTokensLooksWithoutLock checks that looking at the sessions
// doesn't wait for another writer, and so doesn't keep one waiting.
func TestPruneOauthTokensLooksWithoutLock(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	keep := insertOauthToken(t, s, provider.OauthToken{Sub: acct.Did, ClientId: "c"})
	if err := s.db.Create(t.Context(), &provider.OauthUsedRefreshToken{TokenHash: "kept", OauthTokenID: keep.ID}, nil).Error; err != nil {
		t.Fatal(err)
	}
	tx := s.db.Begin(t.Context()) // has the write lock
	defer tx.Rollback()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if n, err := s.pruneOauthTokens(ctx, time.Now()); err != nil || n != 0 {
		t.Errorf("pruned %d beside a writer, error %v; want nothing to do and no wait", n, err)
	}
}

// TestReadPruneBatch checks that SQLite reads the events' entries in the index
// of DIDs, not only their rows, and the last byte of what they hold.
func TestReadPruneBatch(t *testing.T) {
	s := newTestServer(t)
	for i := range 5 {
		if err := s.db.Exec(t.Context(), "INSERT INTO event_records (seq, created_at, did, type, data) VALUES (?, ?, 'did:plc:a', 'commit', ?)", nil,
			i+1, time.Now().Add(-time.Hour), append(make([]byte, 9000), byte(i+1))).Error; err != nil {
			t.Fatal(err)
		}
	}
	var last struct{ Data []byte }
	if err := s.db.Raw(t.Context(), readPruneBatchSQL, nil, time.Now(), 3).Scan(&last).Error; err != nil {
		t.Fatal(err)
	}
	if len(last.Data) != 1 || last.Data[0] != 3 {
		t.Errorf("read up to %v, want the last byte of the third event", last.Data)
	}
	var plan []struct{ Detail string }
	if err := s.db.Raw(t.Context(), "EXPLAIN QUERY PLAN "+readPruneBatchSQL, nil, time.Now(), 3).Scan(&plan).Error; err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprint(plan)
	for _, want := range []string{"idx_event_records_did (did=? AND rowid=?)", "idx_event_records_created_at (created_at<?)"} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan doesn't use %s: %s", want, text)
		}
	}
}

// longWAL makes the WAL so long that who deletes much waits for it to be copied, and
// keeps it from being copied until end is called.
func longWAL(t *testing.T, s *Server) (end func()) {
	t.Helper()
	pool := s.db.Client().ConnPool.(*db.SQLitePool)
	old := patientWALPages
	patientWALPages = 100
	read, err := pool.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"BEGIN DEFERRED", "SELECT COUNT(*) FROM repos"} {
		if _, err := read.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	end = sync.OnceFunc(func() {
		if _, err := read.ExecContext(context.Background(), "ROLLBACK"); err != nil {
			t.Error(err)
		}
		_ = read.Close()
	})
	ctx, stop := context.WithCancel(context.Background())
	kept := make(chan error, 1)
	go func() { kept <- pool.KeepCheckpointed(ctx, 50) }()
	t.Cleanup(func() {
		end()
		stop()
		if err := <-kept; err != nil {
			t.Error(err)
		}
		patientWALPages = old
	})
	for _, q := range []string{"CREATE TABLE filler (v BLOB)", "INSERT INTO filler VALUES (randomblob(500000))"} {
		if err := s.db.Exec(t.Context(), q, nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "the WAL is long and is being kept", func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		return pool.WaitForCheckpoint(ctx, patientWALPages) != nil
	})
	return end
}

// TestDeletionWaitsForCheckpoints: a deletion writes faster than a slow disk takes it.
// It stops for the disk before writers have to, so they never wait for it. Whoever asked
// for it gets an answer all the same, as the account is gone.
func TestDeletionWaitsForCheckpoints(t *testing.T) {
	oldAnswer := deletionAnswerWait
	deletionAnswerWait = 100 * time.Millisecond
	t.Cleanup(func() { deletionAnswerWait = oldAnswer })
	s := newTestServer(t)
	a, other := s.createTestAccount(t, "alice.pds.test"), s.createTestAccount(t, "bob.pds.test")
	const n = 500
	for i := range n {
		if err := s.db.Create(t.Context(), &models.Block{Did: a.Did, Cid: fmt.Appendf(nil, "block %d", i), Rev: "1", Value: []byte("x")}, nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	end := longWAL(t, s)
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		deleteTestAccount(t, s, a, http.StatusOK)
	}()
	select {
	case <-answered:
	case <-time.After(5 * time.Second):
		t.Error("no answer while the deletion waits for the disk")
	}
	if exists, err := s.accountExists(t.Context(), a.Did); err != nil || exists {
		t.Errorf("the account exists: %v, %v", exists, err)
	}
	time.Sleep(200 * time.Millisecond)
	if left := countWhere(t, s, "blocks", "did = ?", a.Did); left < n-10 {
		t.Errorf("%d of %d blocks are left while the WAL is long, want nearly all", left, n)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := s.db.Exec(ctx, "UPDATE repos SET email = email WHERE did = ?", nil, other.Did).Error; err != nil {
		t.Errorf("another account's write meanwhile: %v", err)
	}
	end()
	eventually(t, "the deletion ends", func() bool {
		return countWhere(t, s, "blocks", "did = ?", a.Did) == 0 && countWhere(t, s, "account_deletions", "did = ?", a.Did) == 0
	})
	s.lockRepoWrite(a.Did)() // it is done with the database
}

// TestRevokeAppPasswordDoesNotWaitForCheckpoints: the password works until its sessions
// are gone.
func TestRevokeAppPasswordDoesNotWaitForCheckpoints(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	addAppPassword(t, s, acct.Did, "bot", false)
	addAppSessions(t, s, acct.Did, "bot", 2*sessionPruneBatchSize+7)
	longWAL(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := s.revokeAppPassword(ctx, acct.Did, "bot"); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM app_passwords WHERE did = ?", acct.Did); n != 0 {
		t.Error("the app password is still there")
	}
}

// TestWaitsForADeletionEnd: an unfinished deletion keeps the account's lock, for as long
// as the disk needs. Neither a stop of the server nor a client that has left waits for that.
func TestWaitsForADeletionEnd(t *testing.T) {
	w := newSignupWorld(t, signupDBs(t, "sqlite")(), "brought")
	defer w.stopRelay()
	unlock := w.s.lockRepoWrite(broughtDid)
	defer unlock()
	if err := w.s.db.Create(t.Context(), &models.AccountDeletion{Did: broughtDid}, nil).Error; err != nil {
		t.Fatal(err)
	}
	for name, wait := range map[string]func(ctx context.Context){
		"the routine":                  w.s.accountDeletionRoutine,
		"a signup that brings the DID": func(ctx context.Context) { _, _ = w.signUp(ctx, nil) },
	} {
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			wait(ctx)
		}()
		select {
		case <-ended:
			t.Errorf("%s did not wait", name)
		case <-time.After(200 * time.Millisecond):
		}
		cancel()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Errorf("%s still waits", name)
		}
	}
}
