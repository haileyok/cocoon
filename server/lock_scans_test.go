package server

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
	"gorm.io/gorm"
)

// addAppSessions adds n sessions of an account that began with an app password.
func addAppSessions(t *testing.T, s *Server, did, app string, n int) {
	t.Helper()
	at := models.Session{Did: did, Scope: appPassScope, AppPassword: &app}
	at.CreatedAt = mustRepoActor(t, s, did).Repo.CreatedAt
	at.ExpiresAt = at.CreatedAt.Add(refreshTokenLifetime)
	var sessions []models.Session
	var tokens []models.SessionRefreshToken
	for i := range n {
		at.ID = fmt.Sprintf("%s-%s-%d", did, app, i)
		sessions = append(sessions, at)
		tokens = append(tokens, models.SessionRefreshToken{ID: "token-" + at.ID, SessionID: at.ID, Did: did, CreatedAt: at.CreatedAt, ExpiresAt: at.ExpiresAt})
	}
	for _, rows := range []any{&sessions, &tokens} {
		if err := s.db.Client().CreateInBatches(rows, 500).Error; err != nil {
			t.Fatal(err)
		}
	}
}

// An app password goes with all its sessions, however many a bot has left, and
// only those.
func TestRevokeAppPasswordWithManySessions(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		other := s.createTestAccount(t, "bob.pds.test")
		left := func(did, app string) string {
			t.Helper()
			sessions := countRows(t, s, "SELECT COUNT(*) FROM sessions WHERE did = ? AND app_password = ?", did, app)
			tokens := countRows(t, s, "SELECT COUNT(*) FROM session_refresh_tokens WHERE id LIKE ?", "token-"+did+"-"+app+"-%")
			return fmt.Sprintf("%d passwords, %d sessions, %d tokens", countRows(t, s, "SELECT COUNT(*) FROM app_passwords WHERE did = ? AND name = ?", did, app), sessions, tokens)
		}
		expect := func(did, app string, passwords, sessions int) {
			t.Helper()
			if got, want := left(did, app), fmt.Sprintf("%d passwords, %d sessions, %d tokens", passwords, sessions, sessions); got != want {
				t.Errorf("%s of %s: %s, want %s", app, did, got, want)
			}
		}
		for _, n := range []int{0, 1, sessionPruneBatchSize - 1, sessionPruneBatchSize, 2*sessionPruneBatchSize + 7} {
			for _, did := range []string{acct.Did, other.Did} {
				for _, app := range []string{"bot", "phone"} {
					addAppPassword(t, s, did, app, false)
				}
			}
			addAppSessions(t, s, acct.Did, "bot", n)
			addAppSessions(t, s, acct.Did, "phone", 3)
			addAppSessions(t, s, other.Did, "bot", 2)

			if err := s.revokeAppPassword(t.Context(), acct.Did, "bot"); err != nil {
				t.Fatal(err)
			}
			expect(acct.Did, "bot", 0, 0)
			expect(acct.Did, "phone", 1, 3)
			expect(other.Did, "bot", 1, 2)
			for _, did := range []string{acct.Did, other.Did} {
				for _, app := range []string{"bot", "phone"} {
					if err := s.revokeAppPassword(t.Context(), did, app); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	})
}

// Revoking an app password with many sessions takes several transactions. While any
// of the sessions is left, so is the app password, and it can be revoked again.
func TestRevokeAppPasswordCutShort(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		const n = 6 * sessionPruneBatchSize
		addAppPassword(t, s, acct.Did, "bot", false)
		addAppSessions(t, s, acct.Did, "bot", n)
		state := func() (passwords, sessions int) {
			t.Helper()
			var r struct{ Passwords, Sessions int }
			if err := s.db.Raw(t.Context(), "SELECT (SELECT COUNT(*) FROM app_passwords) AS passwords, (SELECT COUNT(*) FROM sessions) AS sessions", nil).Scan(&r).Error; err != nil {
				t.Fatal(err)
			}
			return r.Passwords, r.Sessions
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.revokeAppPassword(ctx, acct.Did, "bot") }()
		for len(done) == 0 {
			passwords, sessions := state()
			if sessions > 0 && passwords == 0 {
				t.Errorf("%d sessions outlived their app password", sessions)
			}
			if sessions < n {
				break
			}
		}
		cancel()
		err := <-done
		passwords, sessions := state()
		if (err == nil) != (passwords == 0) || (err == nil) != (sessions == 0) {
			t.Errorf("revoking returned %v with %d app passwords and %d sessions left", err, passwords, sessions)
		}
		if err := s.revokeAppPassword(t.Context(), acct.Did, "bot"); err != nil {
			t.Fatal(err)
		}
		if passwords, sessions := state(); passwords != 0 || sessions != 0 {
			t.Errorf("%d app passwords and %d sessions left", passwords, sessions)
		}
	})
}

// On Postgres others can end sessions that a step has chosen and waits for. It ends
// fewer than it may then, but that doesn't mean that there are no more.
func TestRevokeAppPasswordWhileSessionsEnd(t *testing.T) {
	pg := postgresTestDB(t)
	s := newTestServer(t)
	s.db = db.NewDB(pg)
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	acct := s.createTestAccount(t, "alice.pds.test")
	addAppPassword(t, s, acct.Did, "bot", false)
	addAppSessions(t, s, acct.Did, "bot", 2*sessionPruneBatchSize)
	tx := s.db.Client().Begin()
	defer tx.Rollback()
	if res := tx.Exec("DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE did = ? AND app_password = 'bot' LIMIT 3)", acct.Did); res.Error != nil || res.RowsAffected != 3 {
		t.Fatal(res.Error, res.RowsAffected)
	}
	done := make(chan error, 1)
	go func() { done <- s.revokeAppPassword(t.Context(), acct.Did, "bot") }()
	for countRows(t, s, "SELECT COUNT(*) FROM pg_locks WHERE NOT granted AND locktype = 'transactionid' AND pid IN (SELECT pid FROM pg_stat_activity WHERE datname = current_database())") == 0 {
		select {
		case err := <-done:
			t.Fatalf("revoked without waiting for the others: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	if err := tx.Commit().Error; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM sessions"); n != 0 {
		t.Errorf("%d sessions outlived their app password", n)
	}
}

// The indexes of an older version go once the new ones are there, each time that
// version was started in between.
func TestSessionIndexesReplaced(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		gdb := s.db.Client()
		for range 2 {
			for _, setup := range []string{
				"CREATE INDEX idx_sessions_did ON sessions (did)",
				"CREATE INDEX idx_session_refresh_tokens_did ON session_refresh_tokens (did)",
				"CREATE INDEX idx_session_refresh_tokens_expires_at ON session_refresh_tokens (expires_at)",
				"DROP INDEX idx_session_refresh_tokens_used",
				"DROP INDEX idx_sessions_did_app_password",
			} {
				if err := gdb.Exec(setup).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Migrate(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, i := range replacedIndexes {
				if m := gdb.Migrator(); m.HasIndex(i.model, i.name) || !m.HasIndex(i.model, i.by) {
					t.Errorf("%s: %t, %s: %t", i.name, m.HasIndex(i.model, i.name), i.by, m.HasIndex(i.model, i.by))
				}
			}
		}
	})
}

// An older version creates indexes on requests and sessions that no query uses. They go
// at each start after it, and this version doesn't create them itself.
func TestUnusedOauthIndexesDropped(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		gdb := s.db.Client()
		unused := map[any][]string{
			&provider.OauthAuthorizationRequest{}: {"client_id", "deleted_at"},
			&provider.OauthToken{}:                {"client_id", "deleted_at", "expires_at"},
		}
		each := func(do func(model any, table, column, index string)) {
			for model, columns := range unused {
				table := gdb.NamingStrategy.TableName(reflect.TypeOf(model).Elem().Name())
				for _, c := range columns {
					do(model, table, c, "idx_"+table+"_"+c)
				}
			}
		}
		for _, older := range []bool{false, true, false, true} {
			if older {
				each(func(_ any, table, column, index string) {
					if err := gdb.Exec("CREATE INDEX " + index + " ON " + table + " (" + column + ")").Error; err != nil {
						t.Fatal(err)
					}
				})
				if err := s.Migrate(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else if err := gdb.AutoMigrate(&provider.OauthAuthorizationRequest{}, &provider.OauthToken{}); err != nil {
				t.Fatal(err)
			}
			each(func(model any, _, _, index string) {
				if gdb.Migrator().HasIndex(model, index) {
					t.Errorf("after an older version: %t: %s is there", older, index)
				}
			})
		}
	})
}

// Deleting an account deletes the notices for its own spaces, not for those of an
// account whose DID starts like its own.
func TestDeleteAccountSyncerNotices(t *testing.T) {
	eachDatabase(t, func(t *testing.T, backend string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		gdb := s.db.Client()
		if backend == "postgres" {
			// As in a database with an English locale, where % is between / and 0.
			if err := gdb.Exec(`ALTER TABLE space_syncer_notification_retries ALTER COLUMN space TYPE text COLLATE "en-x-icu"`).Error; err != nil {
				t.Fatal(err)
			}
		}
		others := []string{"did:web:a.test0", "did:web:a.test.", "did:web:a.testa", "did:web:a.tes", "did:web:A.test", "did:web:a_test", "did:web:a.test%3A8080", "did:web:a.test-"}
		for _, did := range append([]string{"did:web:a.test", "did:web:a.test"}, others...) {
			sp := fmt.Sprintf("at:space/%s/com.example.space/%d", did, countRows(t, s, "SELECT COUNT(*) FROM space_syncer_notification_retries"))
			if err := gdb.Create(&models.SpaceSyncerNotificationRetry{Space: sp, Endpoint: "https://syncer.example", Token: "t", NoticeJson: "{}"}).Error; err != nil {
				t.Fatal(err)
			}
		}
		if err := gdb.Transaction(func(tx *gorm.DB) error { return s.deleteAccountSpaces(tx, "did:web:a.test") }); err != nil {
			t.Fatal(err)
		}
		if n := countRows(t, s, "SELECT COUNT(*) FROM space_syncer_notification_retries"); n != len(others) {
			t.Errorf("%d notices left, want %d", n, len(others))
		}
		if n := countRows(t, s, "SELECT COUNT(*) FROM space_syncer_notification_retries WHERE substr(space, 1, 24) = 'at:space/did:web:a.test/'"); n != 0 {
			t.Errorf("%d notices of the deleted account left", n)
		}
	})
}
