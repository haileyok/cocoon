package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/google/uuid"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func mustExec(t *testing.T, s *Server, query string, args ...any) {
	t.Helper()
	if err := s.db.Exec(context.Background(), query, nil, args...).Error; err != nil {
		t.Fatal(err)
	}
}

func countRows(t *testing.T, s *Server, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.Raw(context.Background(), query, nil, args...).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// parseSessionToken is checkSessionToken of a token that nobody has read yet.
func (s *Server) parseSessionToken(token string) (*sessionClaims, error) {
	t, ok := decodeToken(token)
	if !ok {
		return nil, fmt.Errorf("no JWT: %s", token)
	}
	return s.checkSessionToken(t)
}

func mustEndSession(t *testing.T, s *Server, sess *Session) {
	t.Helper()
	claims, err := s.parseSessionToken(sess.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.endSession(context.Background(), claims); err != nil {
		t.Fatal(err)
	}
}

// signSessionToken signs any claims, through maps as the jwt package does it.
func (s *Server) signSessionToken(claims jwt.MapClaims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	if claims["scope"] != refreshScope {
		token.Header["kid"] = s.publicKid
	}
	return token.SignedString(s.privateKey)
}

// Session tokens have the text that the jwt package gives them, but for the signature.
func TestSessionTokenText(t *testing.T) {
	s := newTestServer(t)
	now := time.Now()
	for _, sess := range []models.Session{
		{ID: uuid.NewString(), Did: "did:plc:abcdefghijklmnopqrstuvwx", Scope: accessScope},
		{ID: "<&>\u2028\"\\é\xff", Did: "did:web:a%3A1", Scope: appPassPrivilegedScope},
	} {
		got, err := s.signSessionTokens(&sess, "next", now)
		if err != nil {
			t.Fatal(err)
		}
		for i, claims := range []jwt.MapClaims{
			{"scope": sess.Scope, "aud": s.config.Did, "sub": sess.Did, "iat": now.Unix(), "exp": now.Add(accessTokenLifetime).Unix(), "sid": sess.ID},
			{"scope": refreshScope, "aud": s.config.Did, "sub": sess.Did, "iat": now.Unix(), "exp": now.Add(refreshTokenLifetime).Unix(), "sid": sess.ID, "jti": "next"},
		} {
			token := []string{got.AccessToken, got.RefreshToken}[i]
			want, err := s.signSessionToken(claims)
			if err != nil {
				t.Fatal(err)
			}
			text := func(token string) string { return token[:strings.LastIndexByte(token, '.')] }
			if text(token) != text(want) {
				t.Errorf("token %d is\n%s, want\n%s", i, token, want)
			}
			if _, err := jwt.Parse(token, func(*jwt.Token) (any, error) { return s.privateKey.Public(), nil }); err != nil {
				t.Errorf("token %d: %v", i, err)
			}
		}
	}
}

// A refresh token's ID is the last one in the index, so that many of them go to one page.
func TestRefreshTokenIDsRise(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		sess, last := mustCreateSession(t, s, acct.Did), ""
		for i := range 20 {
			id, _ := tokenClaims(t, sess.RefreshToken)["jti"].(string)
			if i > 0 && id <= last {
				t.Fatalf("token %d is %q, after %q", i, id, last)
			}
			last = id
			code, next, body := refresh(s, sess.RefreshToken)
			if code != 200 {
				t.Fatal(code, body)
			}
			sess = next
		}
	})
}

// A used refresh token has two hours left, or what it had if that is less, and
// using it again doesn't give it more.
func TestRefreshGracePeriod(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		expiry := func(token string) time.Time {
			var row models.SessionRefreshToken
			if err := s.db.Client().Where("id = ?", tokenClaims(t, token)["jti"]).First(&row).Error; err != nil {
				t.Fatal(err)
			}
			return row.ExpiresAt
		}
		first := mustCreateSession(t, s, acct.Did)
		_, second, _ := refresh(s, first.RefreshToken)
		used := expiry(first.RefreshToken)
		if left := time.Until(used); left < 2*time.Hour-time.Minute || left > 2*time.Hour {
			t.Fatalf("a used token has %v left, want 2h", left)
		}
		refresh(s, first.RefreshToken)
		if again := expiry(first.RefreshToken); !again.Equal(used) {
			t.Fatalf("using it again moved its expiry from %v to %v", used, again)
		}
		if left := time.Until(expiry(second.RefreshToken)); left < 89*24*time.Hour {
			t.Fatalf("the next token has %v left, want 90 days", left)
		}

		soon := time.Now().UTC().Add(10 * time.Minute).Truncate(time.Millisecond)
		mustExec(t, s, "UPDATE session_refresh_tokens SET expires_at = ? WHERE id = ?", soon, tokenClaims(t, second.RefreshToken)["jti"])
		_, third, _ := refresh(s, second.RefreshToken)
		if got := expiry(second.RefreshToken); !got.Equal(soon) {
			t.Fatalf("a token with 10 minutes left expires at %v after use, want %v", got, soon)
		}

		mustExec(t, s, "UPDATE session_refresh_tokens SET expires_at = ? WHERE id = ?", time.Now().UTC().Add(-time.Second), tokenClaims(t, first.RefreshToken)["jti"])
		if code, _, body := refresh(s, first.RefreshToken); code != 400 || body["error"] != "ExpiredToken" {
			t.Fatalf("after the grace period: %d %v, want ExpiredToken", code, body)
		}
		if code, _, body := refresh(s, third.RefreshToken); code != 200 {
			t.Fatalf("the session's newest token: %d %v", code, body)
		}
	})
}

// A failed refresh changes nothing, so the client can try again.
func TestFailedRefreshRollsBack(t *testing.T) {
	s, session := setupRefreshTest(t)
	dump := func() string {
		var rows []models.SessionRefreshToken
		var sessions []models.Session
		if err := s.db.Client().Find(&rows).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Client().Find(&sessions).Error; err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%+v %+v", rows, sessions)
	}
	before := dump()
	mustExec(t, s, `CREATE TRIGGER reject_refresh BEFORE INSERT ON session_refresh_tokens BEGIN SELECT RAISE(ABORT, 'test failure'); END`)
	if code, _, body := refresh(s, session.RefreshToken); code != 500 {
		t.Fatalf("refresh with a failing database: %d %v", code, body)
	}
	if after := dump(); after != before {
		t.Fatalf("a failed refresh changed\n%s to\n%s", before, after)
	}
	mustExec(t, s, "DROP TRIGGER reject_refresh")
	if code, _, body := refresh(s, session.RefreshToken); code != 200 {
		t.Fatalf("refresh after the failure: %d %v", code, body)
	}
}

// Every authenticated request pays for this.
func TestSessionAuthIsOneQuery(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		sess := mustCreateSession(t, s, acct.Did)
		var queries atomic.Int64
		count := func(*gorm.DB) { queries.Add(1) }
		cb := watched(s.db.Client()).Callback()
		for _, err := range []error{
			cb.Query().Before("gorm:query").Register("test:count", count),
			cb.Raw().Before("gorm:raw").Register("test:count", count),
			cb.Row().Before("gorm:row").Register("test:count", count),
		} {
			if err != nil {
				t.Fatal(err)
			}
		}
		if called, code := runAccessMiddleware(t, s, sess.AccessToken); !called || code != http.StatusOK {
			t.Fatalf("authentication failed: %d", code)
		}
		if n := queries.Load(); n != 1 {
			t.Fatalf("authenticating a request took %d queries, want 1", n)
		}
	})
}

// legacy does what the version before this one did, on its tables.
type legacy struct{ *Server }

func (s legacy) signIn(t *testing.T, did, scope string, at time.Time) *Session {
	t.Helper()
	repo := mustRepoActor(t, s.Server, did).Repo
	jti := uuid.NewString()
	sign := func(scope string, exp time.Time) string {
		token, err := s.signSessionToken(jwt.MapClaims{"scope": scope, "aud": s.config.Did, "sub": did, "iat": at.Unix(), "exp": exp.Unix(), "jti": jti})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	accexp, refexp := at.Add(3*time.Hour), at.Add(7*24*time.Hour)
	sess := &Session{AccessToken: sign(scope, accexp), RefreshToken: sign(refreshScope, refexp)}
	for _, row := range []any{
		&models.Token{Token: sess.AccessToken, Did: did, SessionVersion: repo.SessionVersion, RefreshToken: sess.RefreshToken, CreatedAt: at, ExpiresAt: accexp},
		&models.RefreshToken{Token: sess.RefreshToken, Did: did, SessionVersion: repo.SessionVersion, CreatedAt: at, ExpiresAt: refexp},
	} {
		if err := s.db.Create(context.Background(), row, nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	return sess
}

func (s legacy) signOut(t *testing.T, sess *Session) {
	t.Helper()
	mustExec(t, s.Server, "DELETE FROM refresh_tokens WHERE token = ?", sess.RefreshToken)
	mustExec(t, s.Server, "DELETE FROM tokens WHERE refresh_token = ?", sess.RefreshToken)
}

func (s legacy) refresh(t *testing.T, did string, sess *Session) *Session {
	t.Helper()
	s.signOut(t, sess)
	return s.signIn(t, did, accessScope, time.Now())
}

// accepts reports which of a session's tokens that version would take.
func (s legacy) accepts(t *testing.T, sess *Session) (access, refresh bool) {
	t.Helper()
	const query = "SELECT COUNT(*) FROM %s t JOIN repos r ON r.did = t.did WHERE t.token = ? AND t.session_version = r.session_version"
	return countRows(t, s.Server, fmt.Sprintf(query, "tokens"), sess.AccessToken) == 1,
		countRows(t, s.Server, fmt.Sprintf(query, "refresh_tokens"), sess.RefreshToken) == 1
}

// mustMigrate does to the database what starting the server does.
func mustMigrate(t *testing.T, s *Server) {
	t.Helper()
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := migrateSessions(s.db.Client(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pruneLostAppPasswords(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// otherForm is an ES256 token with its signature in the other of its two
// forms, which is as good: (r, n-s) for (r, s).
func otherForm(t *testing.T, s *Server, token string) string {
	t.Helper()
	i := strings.LastIndexByte(token, '.') + 1
	sig, err := base64.RawURLEncoding.DecodeString(token[i:])
	if err != nil {
		t.Fatal(err)
	}
	n := s.privateKey.Params().N
	new(big.Int).Sub(n, new(big.Int).SetBytes(sig[32:])).FillBytes(sig[32:])
	return token[:i] + base64.RawURLEncoding.EncodeToString(sig)
}

func expectLive(t *testing.T, s *Server, what string, sess *Session) *Session {
	t.Helper()
	if code, body := getSession(s, sess.AccessToken); code != 200 {
		t.Errorf("%s: access token: %d %v", what, code, body)
	}
	code, next, body := refresh(s, sess.RefreshToken)
	if code != 200 {
		t.Fatalf("%s: refresh token: %d %v", what, code, body)
	}
	return next
}

// Sessions that exist when the server is upgraded keep working, with both of
// their tokens, and become like any other at their first refresh.
func TestUpgradeKeepsSessions(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		old := legacy{s}
		signedIn := time.Now().Add(-time.Hour)
		sess := old.signIn(t, acct.Did, accessScope, signedIn)
		staleAccess := old.signIn(t, acct.Did, accessScope, time.Now().Add(-5*24*time.Hour))
		stale := old.signIn(t, acct.Did, accessScope, time.Now().Add(-8*24*time.Hour))
		// Within a day of its expiry a row may still be read, because of how
		// SQLite compares times.
		justExpired := old.signIn(t, acct.Did, accessScope, time.Now().Add(-7*24*time.Hour-time.Hour))
		justExpiredAccess := old.signIn(t, acct.Did, accessScope, time.Now().Add(-4*time.Hour))
		mustExec(t, s, "DELETE FROM refresh_tokens WHERE token = ?", justExpiredAccess.RefreshToken)
		mustMigrate(t, s)

		var row models.Session
		if err := s.db.Client().Where("id = ?", tokenClaims(t, sess.RefreshToken)["jti"]).First(&row).Error; err != nil {
			t.Fatal(err)
		}
		if want := signedIn.Add(7 * 24 * time.Hour); !row.Legacy || row.ExpiresAt.Sub(want).Abs() > time.Millisecond {
			t.Fatalf("copied session: %+v, want it to expire at %v", row, want)
		}
		next := expectLive(t, s, "copied session", sess)
		if got := lifetime(t, next.RefreshToken); got != refreshTokenLifetime {
			t.Errorf("after its first refresh it lives %v", got)
		}
		expectLive(t, s, "the same tokens again", sess)
		expectLive(t, s, "the next tokens", next)

		if code, body := getSession(s, staleAccess.AccessToken); code != 400 || body["error"] != "ExpiredToken" {
			t.Errorf("expired access token: %d %v", code, body)
		}
		if code, _, body := refresh(s, staleAccess.RefreshToken); code != 200 {
			t.Errorf("refresh token of a pair whose access token expired: %d %v", code, body)
		}
		if code, _, body := refresh(s, stale.RefreshToken); code != 400 || body["error"] != "ExpiredToken" {
			t.Errorf("expired refresh token: %d %v", code, body)
		}
		for what, sess := range map[string]*Session{"refresh token long": stale, "refresh token just": justExpired, "only access token just": justExpiredAccess} {
			id := tokenClaims(t, sess.RefreshToken)["jti"]
			if n := countRows(t, s, "SELECT (SELECT COUNT(*) FROM sessions WHERE id = ?) + (SELECT COUNT(*) FROM session_refresh_tokens WHERE session_id = ?)", id, id); n != 0 {
				t.Errorf("a session whose %s expired was copied", what)
			}
		}
	})
}

// Earlier versions stored times in SQLite as text in the server's own zone, and
// SQL compares them as text. Whatever that zone is, sessions are copied until
// the moment they expire, and not deleted before.
func TestUpgradeReadsTimesOfAnyZone(t *testing.T) {
	for _, hours := range []int{-12, -7, 0, 14} {
		t.Run(fmt.Sprintf("UTC%+d", hours), func(t *testing.T) {
			s, _ := setupRefreshTest(t)
			acct := s.createTestAccount(t, "zone.pds.test")
			zone := time.FixedZone("", hours*3600)
			signIn := func(left time.Duration) *Session {
				sess := legacy{s}.signIn(t, acct.Did, accessScope, time.Now().Add(left-7*24*time.Hour))
				text := func(at time.Time) string { return at.In(zone).Format("2006-01-02 15:04:05.999999999-07:00") }
				exp := time.Now().Add(left)
				mustExec(t, s, "UPDATE refresh_tokens SET created_at = ?, expires_at = ? WHERE token = ?", text(exp.Add(-7*24*time.Hour)), text(exp), sess.RefreshToken)
				return sess
			}
			live, over := signIn(30*time.Minute), signIn(-30*time.Minute)
			if _, err := s.pruneSessions(context.Background(), time.Now()); err != nil {
				t.Fatal(err)
			}
			mustMigrate(t, s)
			if _, err := s.pruneSessions(context.Background(), time.Now()); err != nil {
				t.Fatal(err)
			}
			if n := countRows(t, s, "SELECT COUNT(*) FROM session_refresh_tokens WHERE id = ?", tokenClaims(t, over.RefreshToken)["jti"]); n != 0 {
				t.Error("an expired session was copied")
			}
			if code, _, body := refresh(s, live.RefreshToken); code != 200 {
				t.Errorf("a session with half an hour left: %d %v", code, body)
			}
		})
	}
}

// A restricted session stays restricted, and can't be refreshed into a whole
// one after the takedown is lifted.
func TestUpgradeKeepsTakendownSessionsRestricted(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		sess := legacy{s}.signIn(t, acct.Did, takendownScope, time.Now())
		mustExec(t, s, "UPDATE repos SET takedown_ref = 'test' WHERE did = ?", acct.Did)
		mustMigrate(t, s)
		if code, body := bearer(s, http.MethodGet, "app.bsky.actor.getPreferences", sess.AccessToken); code != 200 {
			t.Errorf("a method it may call: %d %v", code, body)
		}
		if code, body := getSession(s, sess.AccessToken); code != 400 || body["message"] != "Bad token scope" {
			t.Errorf("a method it may not call: %d %v", code, body)
		}
		mustExec(t, s, "UPDATE repos SET takedown_ref = NULL WHERE did = ?", acct.Did)
		if code, _, body := refresh(s, sess.RefreshToken); code != 400 || body["error"] != "ExpiredToken" {
			t.Errorf("refresh after the takedown was lifted: %d %v", code, body)
		}
	})
}

// If the server is rolled back, sessions are as the earlier version expects
// them, and upgrading once more revives none that either version ended.
func TestUpgradeRollbackUpgrade(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		old := legacy{s}
		bob := s.createTestAccount(t, "bob.pds.test")
		carol := s.createTestAccount(t, "carol.pds.test")
		signIn := func() *Session { return old.signIn(t, acct.Did, accessScope, time.Now()) }
		idle, refreshedNew, outNew := signIn(), signIn(), signIn()
		outOld, refreshedOld := signIn(), signIn()
		bobs := old.signIn(t, bob.Did, accessScope, time.Now())
		carols := old.signIn(t, carol.Did, accessScope, time.Now())

		// Upgrade.
		mustMigrate(t, s)
		refreshedNewNext := expectLive(t, s, "refreshed by the new version", refreshedNew)
		begunNew := mustCreateSession(t, s, acct.Did)
		addAppPassword(t, s, acct.Did, "app", false)
		carolsNew := mustCreateSession(t, s, carol.Did)
		if code, body := bearer(s, http.MethodPost, "com.atproto.server.deleteSession", outNew.RefreshToken); code != 200 {
			t.Fatalf("deleteSession: %d %v", code, body)
		}
		if err := s.db.ResetPassword(context.Background(), bob.Did, "hash", nil); err != nil {
			t.Fatal(err)
		}

		// Restarting without a rollback changes nothing.
		mustMigrate(t, s)
		expectEnded(t, s, "ExpiredToken", outNew, bobs)
		if code, body := getSession(s, idle.AccessToken); code != 200 {
			t.Fatalf("idle session after a restart: %d %v", code, body)
		}

		// Roll back.
		for _, tc := range []struct {
			what string
			sess *Session
			want bool
		}{
			{"idle", idle, true}, {"to be signed out", outOld, true}, {"to be refreshed", refreshedOld, true},
			{"refreshed by the new version", refreshedNew, false},
			{"signed out by the new version", outNew, false},
			{"ended by a password reset", bobs, false},
		} {
			if access, refresh := old.accepts(t, tc.sess); access != tc.want || refresh != tc.want {
				t.Errorf("after a rollback, %s: access %v, refresh %v, want %v", tc.what, access, refresh, tc.want)
			}
		}
		old.signOut(t, outOld)
		refreshedOldNext := old.refresh(t, acct.Did, refreshedOld)
		begunOld := signIn()
		// An account deleted there, without its app passwords.
		dave := s.createTestAccount(t, "dave.pds.test")
		addAppPassword(t, s, dave.Did, "app", false)
		mustExec(t, s, "DELETE FROM repos WHERE did = ?", dave.Did)
		// A password reset there.
		mustExec(t, s, "UPDATE repos SET session_version = session_version + 1 WHERE did = ?", carol.Did)
		mustExec(t, s, "DELETE FROM tokens WHERE did = ?", carol.Did)
		mustExec(t, s, "DELETE FROM refresh_tokens WHERE did = ?", carol.Did)

		// Upgrade again.
		mustMigrate(t, s)
		expectEnded(t, s, "ExpiredToken", outNew, bobs, outOld, refreshedOld, carols, carolsNew)
		if n := countRows(t, s, "SELECT COUNT(*) FROM app_passwords"); n != 1 {
			t.Errorf("%d app passwords, want only that of the account that is left", n)
		}
		for what, sess := range map[string]*Session{
			"idle": idle, "begun by the new version": begunNew, "refreshed by the new version": refreshedNewNext,
			"begun during the rollback": begunOld, "refreshed during the rollback": refreshedOldNext,
		} {
			expectLive(t, s, what, sess)
		}
	})
}

// However a session from before the upgrade ends, and whatever is left of it in
// either version's tables by then, nothing brings it back: not a restart, and
// not a rollback.
func TestEndedSessionsFromBeforeTheUpgradeStayEnded(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		old := legacy{s}
		signOut := func(token string) {
			t.Helper()
			if code, body := bearer(s, http.MethodPost, "com.atproto.server.deleteSession", token); code != 200 {
				t.Fatalf("deleteSession: %d %v", code, body)
			}
		}
		for what, end := range map[string]func(sess *Session){
			"signed out after a thief refreshed with the other form of its token": func(sess *Session) {
				if code, _, body := refresh(s, otherForm(t, s, sess.RefreshToken)); code != 200 {
					t.Fatalf("the other form isn't accepted, so this tests nothing: %d %v", code, body)
				}
				signOut(expectLive(t, s, "the owner's", sess).RefreshToken)
			},
			"signed out with the other form of its refresh token": func(sess *Session) { signOut(otherForm(t, s, sess.RefreshToken)) },
			"signed out after its access token's row was pruned": func(sess *Session) {
				mustExec(t, s, "DELETE FROM tokens WHERE token = ?", sess.AccessToken)
				signOut(sess.RefreshToken)
			},
			"used up, two hours ago, by the other form of its token": func(sess *Session) {
				_, next, _ := refresh(s, otherForm(t, s, sess.RefreshToken))
				mustExec(t, s, "UPDATE session_refresh_tokens SET expires_at = ? WHERE id = ?", time.Now().UTC().Add(-time.Second), tokenClaims(t, sess.RefreshToken)["jti"])
				if _, err := s.pruneSessions(context.Background(), time.Now()); err != nil {
					t.Fatal(err)
				}
				expectLive(t, s, "the next token", next)
				sess.AccessToken = "the session goes on, so this would still work"
			},
		} {
			sess := old.signIn(t, acct.Did, accessScope, time.Now())
			other := old.signIn(t, acct.Did, accessScope, time.Now())
			mustMigrate(t, s)
			end(sess)
			for _, when := range []string{"at once", "after a restart"} {
				if code, _, body := refresh(s, sess.RefreshToken); code != 400 || body["error"] != "ExpiredToken" {
					t.Errorf("%s, %s: refresh: %d %v", what, when, code, body)
				}
				if code, body := getSession(s, sess.AccessToken); code == 200 {
					t.Errorf("%s, %s: getSession: %d %v", what, when, code, body)
				}
				mustMigrate(t, s)
			}
			if access, refresh := old.accepts(t, sess); access || refresh {
				t.Errorf("%s: after a rollback: access %v, refresh %v", what, access, refresh)
			}
			expectLive(t, s, what+": the account's other session", other)
		}
	})
}

// Commands run Migrate, perhaps beside a server, and must not touch sessions
// there. Serve takes over those of an earlier version, before it listens.
func TestOnlyServeCopiesSessions(t *testing.T) {
	s, acct := serveTestServer(t)
	old := legacy{s}
	old.signIn(t, acct.Did, accessScope, time.Now())
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM sessions"); n != 0 {
		t.Fatal("Migrate copied a session")
	}
	if err := s.Serve(context.Background()); !errors.Is(err, errTestListen) {
		t.Fatalf("Serve: %v", err)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM sessions WHERE legacy = ?", true); n != 1 {
		t.Fatal("Serve didn't copy the session")
	}
	// A session that ended while a command was at it.
	mustExec(t, s, "DELETE FROM sessions")
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM sessions"); n != 0 {
		t.Fatal("Migrate brought a session back")
	}
}

var errTestListen = errors.New("the test doesn't listen")

// serveTestServer is a server whose Serve returns errTestListen when it has
// done all it does before it listens.
func serveTestServer(t *testing.T) (*Server, *testAccount) {
	s := newTestServer(t)
	s.echo = echo.New()
	s.echo.Validator = newTestValidator()
	s.httpd = &http.Server{Addr: "127.0.0.1:0"}
	s.listen = func(context.Context, string) (net.Listener, error) { return nil, errTestListen }
	return s, s.createTestAccount(t, "serve.pds.test")
}

// If the sessions can't be copied after a rollback, people have to sign in
// again. Those that ended during the rollback don't live on as they were copied
// the time before, and if even that can't be made sure of, nothing is served.
func TestServeWhenSessionsCannotBeCopied(t *testing.T) {
	for _, tc := range []struct {
		what, trigger string
		want          error
	}{
		{"copying fails", "BEFORE INSERT ON sessions WHEN NEW.legacy", errTestListen},
		{"forgetting the old copies fails", "BEFORE DELETE ON sessions WHEN OLD.legacy", nil},
	} {
		t.Run(tc.what, func(t *testing.T) {
			s, acct := serveTestServer(t)
			old := legacy{s}
			out, begunNew := old.signIn(t, acct.Did, accessScope, time.Now()), mustCreateSession(t, s, acct.Did)
			mustMigrate(t, s)
			old.signOut(t, out) // rolled back
			mustExec(t, s, "CREATE TRIGGER broken "+tc.trigger+" BEGIN SELECT RAISE(ABORT, 'disk full'); END")
			if tc.want != nil {
				old.signIn(t, acct.Did, accessScope, time.Now())
			}

			err := s.Serve(context.Background())
			if tc.want == nil {
				if err == nil || errors.Is(err, errTestListen) || !strings.Contains(err.Error(), "disk full") {
					t.Fatalf("Serve: %v, want it to stop before it listens", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("Serve: %v", err)
			}
			expectEnded(t, s, "ExpiredToken", out)
			expectLive(t, s, "session begun by the new version", begunNew)
		})
	}
}

// Databases have as many rows as people signed in during the last week, more
// than fit in one statement.
func TestUpgradeCopiesManySessions(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		const n = 2*legacyTokenPage + 7
		version := mustRepoActor(t, s, acct.Did).SessionVersion
		var access []models.Token
		var refreshes []models.RefreshToken
		now := time.Now()
		for i := range n {
			token := func(scope string) string {
				enc := base64.RawURLEncoding.EncodeToString
				return enc([]byte(`{"alg":"ES256"}`)) + "." + enc(fmt.Appendf(nil, `{"jti":"j%d","scope":%q}`, i, scope)) + ".AA"
			}
			access = append(access, models.Token{Token: token(accessScope), Did: acct.Did, SessionVersion: version, RefreshToken: token(refreshScope), CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
			refreshes = append(refreshes, models.RefreshToken{Token: token(refreshScope), Did: acct.Did, SessionVersion: version, CreatedAt: now, ExpiresAt: now.Add(48 * time.Hour)})
		}
		if err := s.db.Client().CreateInBatches(access, 500).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Client().CreateInBatches(refreshes, 500).Error; err != nil {
			t.Fatal(err)
		}
		mustMigrate(t, s)
		for _, table := range []string{"sessions", "session_refresh_tokens"} {
			if got := countRows(t, s, "SELECT COUNT(*) FROM "+table); got != n {
				t.Errorf("%s has %d rows, want %d", table, got, n)
			}
		}
	})
}

// The same key signs OAuth access tokens. One sent as a bearer token is not a
// session, whatever its claims.
func TestBoundTokenIsNotASession(t *testing.T) {
	s, session := setupRefreshTest(t)
	claims := tokenClaims(t, session.AccessToken)
	claims["cnf"] = map[string]string{"jkt": "x"}
	token, err := s.signSessionToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/xrpc/com.atproto.server.getSession", deleteSessionPath} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if path == deleteSessionPath {
			r.Method = http.MethodPost
		}
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}

// Expired sessions and tokens are deleted, however many there are, and nothing
// that still works is.
func TestPruneSessions(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		ctx := context.Background()
		old := legacy{s}
		now := time.Now().UTC()

		live := mustCreateSession(t, s, acct.Did)
		_, next, _ := refresh(s, live.RefreshToken)
		liveOld := old.signIn(t, acct.Did, accessScope, now.Add(-time.Hour))
		old.signIn(t, acct.Did, accessScope, now.Add(-9*24*time.Hour))
		// Its access token expired long ago, its refresh token hasn't.
		oldAccess := old.signIn(t, acct.Did, accessScope, now.Add(-3*24*time.Hour))
		mustMigrate(t, s)

		const abandoned = 2*sessionPruneBatchSize + 3
		var sessions []models.Session
		var tokens []models.SessionRefreshToken
		for i := range abandoned {
			id := fmt.Sprintf("abandoned-%d", i)
			sessions = append(sessions, models.Session{ID: id, Did: acct.Did, Scope: accessScope, CreatedAt: now, ExpiresAt: now.Add(-time.Second)})
			tokens = append(tokens, models.SessionRefreshToken{ID: id, SessionID: id, Did: acct.Did, CreatedAt: now, ExpiresAt: now.Add(-time.Second)})
		}
		if err := s.db.Client().CreateInBatches(sessions, 500).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Client().CreateInBatches(tokens, 500).Error; err != nil {
			t.Fatal(err)
		}

		n, err := s.pruneSessions(ctx, now)
		if err != nil {
			t.Fatal(err)
		}
		if want := int64(2*abandoned + 2 + 1); n != want {
			t.Errorf("pruned %d rows, want %d", n, want)
		}
		for table, want := range map[string]int{"sessions": 3, "session_refresh_tokens": 4, "tokens": 1, "refresh_tokens": 2} {
			if got := countRows(t, s, "SELECT COUNT(*) FROM "+table); got != want {
				t.Errorf("%s: %d rows left, want %d", table, got, want)
			}
		}
		expectLive(t, s, "refreshed session, used token", live)
		expectLive(t, s, "refreshed session, new token", next)
		expectLive(t, s, "session of an earlier version", liveOld)
		if code, _, body := refresh(s, oldAccess.RefreshToken); code != 200 {
			t.Errorf("session whose access token expired: %d %v", code, body)
		}
	})
}

// Clients sign out late, with a token that has expired by then.
func TestSignOutWithExpiredToken(t *testing.T) {
	s, _ := setupRefreshTest(t)
	acct := s.createTestAccount(t, "late.pds.test")
	sess := legacy{s}.signIn(t, acct.Did, accessScope, time.Now().Add(-8*24*time.Hour))
	if code, body := bearer(s, http.MethodPost, "com.atproto.server.deleteSession", sess.RefreshToken); code != 200 {
		t.Fatalf("deleteSession: %d %v", code, body)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM refresh_tokens WHERE did = ?", acct.Did); n != 0 {
		t.Fatal("the expired token's row stayed")
	}
}

// What the database can't do is logged, but not with the tokens it was asked
// about: whoever reads the log could use them.
func TestSessionQueriesDontLogTokens(t *testing.T) {
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		what, method string
		ctx          context.Context
		broken       string
	}{
		{"a client that hung up", "getSession", gone, ""},
		{"a broken table", "getSession", context.Background(), "sessions"},
		{"a broken table", "refreshSession", context.Background(), "session_refresh_tokens"},
		{"a table it can't delete from", "refreshSession", context.Background(), "refresh_tokens"},
		{"a table it can't delete from", "deleteSession", context.Background(), "refresh_tokens"},
	} {
		t.Run(strings.TrimSpace(tc.method+" with "+tc.what+" "+tc.broken), func(t *testing.T) {
			s, _ := setupRefreshTest(t)
			acct := s.createTestAccount(t, "log.pds.test")
			sess := legacy{s}.signIn(t, acct.Did, accessScope, time.Now())
			mustMigrate(t, s)
			switch tc.what {
			case "a broken table":
				mustExec(t, s, "DROP TABLE "+tc.broken)
			case "a table it can't delete from": // so that the statement with the token fails
				mustExec(t, s, "CREATE TRIGGER broken BEFORE DELETE ON "+tc.broken+" BEGIN SELECT RAISE(ABORT, 'disk full'); END")
			}
			var logs bytes.Buffer
			s.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			s.db = db.NewDB(s.db.Client().Session(&gorm.Session{Logger: NewGormLogger(s.logger)}))

			verb, token := http.MethodPost, sess.RefreshToken
			if tc.method == "getSession" {
				verb, token = http.MethodGet, sess.AccessToken
			}
			r := httptest.NewRequest(verb, "/xrpc/com.atproto.server."+tc.method, nil).WithContext(tc.ctx)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, r)
			if w.Code < 499 || !strings.Contains(logs.String(), "id = ?") && !strings.Contains(logs.String(), "token = ?") {
				t.Fatalf("no failed query was logged: %d %s", w.Code, logs.String())
			}
			for what, secret := range map[string]string{"access token": sess.AccessToken, "refresh token": sess.RefreshToken} {
				if strings.Contains(logs.String(), secret[len(secret)-40:]) {
					t.Errorf("the log has the %s: %s", what, logs.String())
				}
			}
		})
	}
}
