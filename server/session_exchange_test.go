package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
)

// refreshAsBefore is how refreshSession exchanged a token up to 2478070.
func refreshAsBefore(ctx context.Context, s *Server, claims *sessionClaims) (scope, nextID string, err error) {
	now := time.Now().UTC()
	var sess models.Session
	nextID = uuid.NewString()
	err = s.db.Transaction(ctx, func(tx *db.DB) error {
		if err := tx.Raw(ctx, `UPDATE sessions SET expires_at = ?, legacy = ? WHERE id = ? AND did = ?
			AND session_version = (SELECT session_version FROM repos WHERE did = ?) RETURNING *`,
			nil, now.Add(refreshTokenLifetime), false, claims.SessionID, claims.Did, claims.Did).Scan(&sess).Error; err != nil {
			return err
		}
		if sess.ID == "" {
			return errSessionEnded
		}
		var token models.SessionRefreshToken
		if err := tx.Raw(ctx, "SELECT * FROM session_refresh_tokens WHERE id = ? AND session_id = ?",
			nil, claims.TokenID, sess.ID).Scan(&token).Error; err != nil {
			return err
		}
		if token.ID == "" || !now.Before(token.ExpiresAt) {
			return errSessionEnded
		}
		if token.NextID != nil {
			nextID = *token.NextID
			return nil
		}
		expires := now.Add(refreshGracePeriod)
		if token.ExpiresAt.Before(expires) {
			expires = token.ExpiresAt.UTC()
		}
		if err := tx.Exec(ctx, "UPDATE session_refresh_tokens SET next_id = ?, expires_at = ? WHERE id = ?",
			nil, nextID, expires, token.ID).Error; err != nil {
			return err
		}
		if err := tx.Create(ctx, &models.SessionRefreshToken{
			ID: nextID, SessionID: sess.ID, Did: sess.Did, CreatedAt: now, ExpiresAt: now.Add(refreshTokenLifetime),
		}, nil).Error; err != nil {
			return err
		}
		if !claims.legacy {
			return nil
		}
		return deleteLegacyTokens(ctx, tx, sess.Did, sess.ID)
	})
	return sess.Scope, nextID, err
}

// A refresh leads to what it did before, whatever state the token, the session and the
// account are in. Only the session's own expiry may be later.
func TestRefreshOutcomesAsBefore(t *testing.T) {
	type state struct {
		name  string
		setup func(t *testing.T, s *Server, c *sessionClaims)
	}
	token := func(set string, args ...any) func(*testing.T, *Server, *sessionClaims) {
		return func(t *testing.T, s *Server, c *sessionClaims) {
			mustExec(t, s, "UPDATE session_refresh_tokens SET "+set+" WHERE id = ?", append(args, c.TokenID)...)
		}
	}
	at := func(d time.Duration) time.Time { return time.Now().UTC().Add(d) }
	tokens := []state{
		{"unused", func(*testing.T, *Server, *sessionClaims) {}},
		{"unused, ends soon", token("expires_at = ?", at(10*time.Minute))},
		{"unused, expired", token("expires_at = ?", at(-time.Millisecond))},
		{"used", token("next_id = 'successor', expires_at = ?", at(time.Hour))},
		{"used, grace over", token("next_id = 'successor', expires_at = ?", at(-time.Millisecond))},
		{"gone", func(t *testing.T, s *Server, c *sessionClaims) {
			mustExec(t, s, "DELETE FROM session_refresh_tokens WHERE id = ?", c.TokenID)
		}},
		{"another session's", token("session_id = 'another'")},
	}
	session := func(query string, args ...any) func(*testing.T, *Server, *sessionClaims) {
		return func(t *testing.T, s *Server, c *sessionClaims) { mustExec(t, s, query, append(args, c.SessionID)...) }
	}
	account := func(query string) func(*testing.T, *Server, *sessionClaims) {
		return func(t *testing.T, s *Server, c *sessionClaims) { mustExec(t, s, query, c.Did) }
	}
	sessions := []state{
		{"live", func(*testing.T, *Server, *sessionClaims) {}},
		{"marked as expired", session("UPDATE sessions SET expires_at = ? WHERE id = ?", at(-time.Hour))},
		{"with another scope", session("UPDATE sessions SET scope = 'com.atproto.appPassPrivileged' WHERE id = ?")},
		{"copied from an older version", func(t *testing.T, s *Server, c *sessionClaims) {
			mustExec(t, s, "UPDATE sessions SET legacy = ? WHERE id = ?", true, c.SessionID)
			c.legacy = true
		}},
		{"copied, with a token of this version", session("UPDATE sessions SET legacy = ? WHERE id = ?", true)},
		{"gone", session("DELETE FROM sessions WHERE id = ?")},
		{"another account's", func(_ *testing.T, _ *Server, c *sessionClaims) { c.Did = "did:plc:another" }},
		{"from before a sign-out everywhere", account("UPDATE repos SET session_version = session_version + 1 WHERE did = ?")},
		{"of an account that is gone", account("DELETE FROM repos WHERE did = ?")},
		{"of a deactivated account", account("UPDATE repos SET deactivated = true WHERE did = ?")},
		{"ended by a new password", func(t *testing.T, s *Server, c *sessionClaims) {
			if err := s.db.ResetPassword(t.Context(), c.Did, "hash", nil); err != nil {
				t.Fatal(err)
			}
		}},
		{"ended by a takedown", func(t *testing.T, s *Server, c *sessionClaims) {
			if err := s.setRepoTakedown(t.Context(), c.Did, true, nil); err != nil {
				t.Fatal(err)
			}
		}},
		{"of an app password that was revoked", func(t *testing.T, s *Server, c *sessionClaims) {
			mustExec(t, s, "UPDATE sessions SET app_password = 'bot' WHERE id = ?", c.SessionID)
			addAppPassword(t, s, c.Did, "bot", false)
			if err := s.revokeAppPassword(t.Context(), c.Did, "bot"); err != nil {
				t.Fatal(err)
			}
		}},
	}
	eachSessionDB(t, func(t *testing.T, s *Server, _ *testAccount) {
		n, refused, repeated := 0, 0, 0
		for _, sess := range sessions {
			for _, tok := range tokens {
				t.Run(sess.name+"/"+tok.name, func(t *testing.T) {
					var got [2]string
					for i := range got {
						n++
						acct := s.createTestAccount(t, fmt.Sprintf("a%d.pds.test", n))
						claims, err := s.parseSessionToken(mustCreateSession(t, s, acct.Did).RefreshToken)
						if err != nil {
							t.Fatal(err)
						}
						did := acct.Did
						tok.setup(t, s, claims)
						sess.setup(t, s, claims)
						before := sessionRows(t, s, did)
						var scope, next string
						if i == 0 {
							scope, next, err = refreshAsBefore(t.Context(), s, claims)
						} else {
							var signed *Session
							if signed, err = s.refreshSession(t.Context(), claims); err == nil {
								scope = tokenClaims(t, signed.AccessToken)["scope"].(string)
								next = tokenClaims(t, signed.RefreshToken)["jti"].(string)
							}
						}
						after := sessionRows(t, s, did)
						switch {
						case errors.Is(err, errSessionEnded):
							got[i] = "refused"
							refused++
							if !slices.Equal(before, after) {
								t.Errorf("a refusal changed\n%s\nto\n%s", strings.Join(before, "\n"), strings.Join(after, "\n"))
							}
						case err != nil:
							t.Fatal(err)
						default:
							got[i] = scope + "\n" + strings.Join(after, "\n")
							if next == "successor" {
								repeated++
								got[i] += "\nrepeated"
							}
							got[i] = strings.NewReplacer(did, "DID", claims.SessionID, "SESSION", claims.TokenID, "TOKEN", next, "NEXT").Replace(got[i])
						}
					}
					if got[0] != got[1] {
						t.Errorf("before:\n%s\nnow:\n%s", got[0], got[1])
					}
				})
			}
		}
		if refused < 20 || repeated < 6 {
			t.Errorf("%d refusals and %d repeats", refused, repeated)
		}
	})
}

// sessionRows describes an account's sessions and refresh tokens. Times are to the minute,
// and a session's is left out unless it is too early for the tokens it has.
func sessionRows(t *testing.T, s *Server, did string) (all []string) {
	t.Helper()
	var sessions []models.Session
	var tokens []models.SessionRefreshToken
	if err := errors.Join(s.db.Client().Where("did = ?", did).Find(&sessions).Error, s.db.Client().Where("did = ?", did).Find(&tokens).Error); err != nil {
		t.Fatal(err)
	}
	for _, x := range sessions {
		all = append(all, fmt.Sprintf("session %s %s %d legacy=%t", x.ID, x.Scope, x.SessionVersion, x.Legacy))
	}
	for _, x := range tokens {
		next := "unused"
		if x.NextID != nil {
			next = *x.NextID
		}
		all = append(all, fmt.Sprintf("token %s of %s, %s, %s left", x.ID, x.SessionID, next, time.Until(x.ExpiresAt).Round(time.Minute)))
	}
	return all
}

// A session's expiry is only for cleaning up. It is never earlier than that of a token
// signed for it, at most a day later, and moves once a day.
func TestSessionExpiresAfterItsTokens(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		tokens := mustCreateSession(t, s, acct.Did)
		id := tokenClaims(t, tokens.RefreshToken)["sid"]
		expiry := func() time.Time {
			t.Helper()
			var sess models.Session
			if err := s.db.Client().Where("id = ?", id).First(&sess).Error; err != nil {
				t.Fatal(err)
			}
			for _, token := range []string{tokens.AccessToken, tokens.RefreshToken} {
				if exp := time.Unix(int64(tokenClaims(t, token)["exp"].(float64)), 0); sess.ExpiresAt.Before(exp) {
					t.Errorf("the session expires at %s, before a token of it at %s", sess.ExpiresAt, exp)
				}
			}
			if n := countRows(t, s, "SELECT COUNT(*) FROM session_refresh_tokens t JOIN sessions s ON s.id = t.session_id WHERE t.expires_at > s.expires_at"); n != 0 {
				t.Errorf("%d tokens expire after their session", n)
			}
			if left := time.Until(sess.ExpiresAt); left > refreshTokenLifetime+24*time.Hour {
				t.Errorf("the session has %s left", left)
			}
			return sess.ExpiresAt
		}
		first := expiry()
		for range 3 {
			used := tokens.RefreshToken
			for range 2 { // the second time is a repeat
				code, next, body := refresh(s, used)
				if code != 200 {
					t.Fatal(code, body)
				}
				tokens = next
				if got := expiry(); !got.Equal(first) {
					t.Errorf("a refresh on the first day moved the session's expiry from %s to %s", first, got)
				}
			}
		}
		// Later, and in a session that an older version refreshed last.
		for _, left := range []time.Duration{refreshTokenLifetime - time.Second, refreshTokenLifetime - 30*24*time.Hour, time.Minute} {
			for _, repeat := range []bool{false, true} {
				used := tokens.RefreshToken
				if repeat {
					if code, _, body := refresh(s, used); code != 200 {
						t.Fatal(code, body)
					}
				}
				mustExec(t, s, "UPDATE sessions SET expires_at = ? WHERE id = ?", time.Now().UTC().Add(left), id)
				code, next, body := refresh(s, used)
				if code != 200 {
					t.Fatal(code, body)
				}
				tokens = next
				expiry()
			}
		}
	})
}

// Cleaning up takes a session's unused token along, and those whose session is gone. It
// leaves an unused token whose session is there.
func TestPruneUnusedTokens(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		now := time.Now().UTC()
		add := func(id string, session bool, used bool, expires time.Duration) {
			t.Helper()
			row := models.SessionRefreshToken{ID: id, SessionID: "s-" + id, Did: acct.Did, CreatedAt: now, ExpiresAt: now.Add(expires)}
			if used {
				row.NextID = &id
			}
			if session {
				if err := s.db.Client().Create(&models.Session{ID: row.SessionID, Did: acct.Did, Scope: accessScope, CreatedAt: now, ExpiresAt: now.Add(expires)}).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := s.db.Client().Create(&row).Error; err != nil {
				t.Fatal(err)
			}
		}
		add("expired with its session", true, false, -time.Minute)
		add("live", true, false, time.Hour)
		add("live, used", true, true, time.Hour)
		add("used, expired", true, true, -time.Minute)
		for i := range 2*sessionPruneBatchSize + 1 {
			add(fmt.Sprintf("without a session %d", i), false, false, time.Hour)
		}
		add("expired without a session", false, false, -time.Minute)
		add("used without a session", false, true, -time.Minute)
		if _, err := s.pruneSessions(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		if n := countRows(t, s, "SELECT COUNT(*) FROM session_refresh_tokens WHERE id IN ('expired with its session', 'used, expired', 'used without a session')"); n != 0 {
			t.Errorf("%d expired tokens left", n)
		}
		if _, err := s.pruneLostRefreshTokens(t.Context()); err != nil {
			t.Fatal(err)
		}
		var left []string
		if err := s.db.Client().Raw("SELECT id FROM session_refresh_tokens ORDER BY id").Scan(&left).Error; err != nil {
			t.Fatal(err)
		}
		if want := []string{"live", "live, used"}; !slices.Equal(left, want) {
			t.Errorf("%d left: %.200v, want %v", len(left), left, want)
		}
		if n := countRows(t, s, "SELECT COUNT(*) FROM sessions"); n != 2 {
			t.Errorf("%d sessions left, want 2", n)
		}
	})
}

// In a group a refresh runs again if another write in it fails, and may be beside another
// refresh with the same token.
func TestExchangeRefreshTokenAgain(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		claims, err := s.parseSessionToken(mustCreateSession(t, s, acct.Did).RefreshToken)
		if err != nil {
			t.Fatal(err)
		}
		before := sessionRows(t, s, acct.Did)
		exchange := func(tx *db.DB, claims *sessionClaims) (scope, next string) {
			t.Helper()
			scope, next, err := exchangeRefreshToken(t.Context(), tx, claims, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			return scope, next
		}
		var undone string
		failed := errors.New("another one failed")
		if err := s.db.Transaction(t.Context(), func(tx *db.DB) error {
			if _, undone = exchange(tx, claims); undone == "" {
				t.Error("refused")
			}
			return failed
		}); !errors.Is(err, failed) {
			t.Fatal(err)
		}
		if after := sessionRows(t, s, acct.Did); !slices.Equal(before, after) {
			t.Errorf("the rollback left %v", after)
		}
		if err := s.db.Transaction(t.Context(), func(tx *db.DB) error {
			unknown := *claims
			unknown.TokenID = "unknown"
			if scope, next := exchange(tx, &unknown); scope != "" || next != "" {
				t.Errorf("an unknown token got %q and %q", scope, next)
			}
			scope, first := exchange(tx, claims)
			again, second := exchange(tx, claims)
			if first == "" || first == undone || second != first || scope != accessScope || again != scope {
				t.Errorf("got %q %q, then %q %q; undone was %q", scope, first, again, second, undone)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if n := countRows(t, s, "SELECT COUNT(*) FROM session_refresh_tokens"); n != 2 {
			t.Errorf("%d tokens, want 2", n)
		}
	})
}

// On Postgres a refresh and a sign-out of one session take turns. If the sign-out is first
// the session has ended, and if it is second no token is left.
func TestRefreshAndSignOutTakeTurnsPostgres(t *testing.T) {
	pg := postgresTestDB(t)
	s := newTestServer(t)
	s.db = db.NewDB(pg)
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.evtman = s.newTestEvtman(t) // refreshes are stored through it
	acct := s.createTestAccount(t, "alice.pds.test")
	refresh := func(ctx context.Context, c *sessionClaims) error {
		_, err := s.refreshSession(ctx, c)
		return err
	}
	for _, tt := range []struct {
		name   string
		first  func(ctx context.Context, tx *db.DB, c *sessionClaims) error
		second func(ctx context.Context, c *sessionClaims) error
		commit bool
		want   error
		tokens int
	}{
		{"a sign-out, then a refresh", endOnlySession, refresh, true, errSessionEnded, 1},
		{"a sign-out that fails, then a refresh", endOnlySession, refresh, false, nil, 2},
		{"a refresh, then a sign-out", exchangeOnly, s.endSession, true, nil, 0},
		{"a refresh that fails, then a sign-out", exchangeOnly, s.endSession, false, nil, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := s.parseSessionToken(mustCreateSession(t, s, acct.Did).RefreshToken)
			if err != nil {
				t.Fatal(err)
			}
			tx := s.db.Client().Begin()
			defer tx.Rollback()
			if err := tt.first(t.Context(), db.NewDB(tx), claims); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- tt.second(t.Context(), claims) }()
			for countRows(t, s, "SELECT COUNT(*) FROM pg_locks WHERE NOT granted AND locktype = 'transactionid' AND pid IN (SELECT pid FROM pg_stat_activity WHERE datname = current_database())") == 0 {
				select {
				case err := <-done:
					t.Fatalf("the second didn't wait for the first: %v", err)
				case <-time.After(time.Millisecond):
				}
			}
			end := (*gorm.DB).Rollback
			if tt.commit {
				end = (*gorm.DB).Commit
			}
			if err := end(tx).Error; err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, tt.want) {
				t.Errorf("got %v, want %v", err, tt.want)
			}
			if n := countRows(t, s, "SELECT COUNT(*) FROM session_refresh_tokens WHERE session_id = ?", claims.SessionID); n != tt.tokens {
				t.Errorf("%d tokens, want %d", n, tt.tokens)
			}
		})
	}
}

// endOnlySession is a sign-out that hasn't got to the tokens yet.
func endOnlySession(ctx context.Context, tx *db.DB, c *sessionClaims) error {
	return tx.Exec(ctx, "DELETE FROM sessions WHERE id = ?", nil, c.SessionID).Error
}

func exchangeOnly(ctx context.Context, tx *db.DB, c *sessionClaims) error {
	_, next, err := exchangeRefreshToken(ctx, tx, c, time.Now().UTC())
	if err == nil && next == "" {
		err = errSessionEnded
	}
	return err
}
