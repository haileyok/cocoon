package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// eachSessionDB runs a test on SQLite and, if COCOON_TEST_POSTGRES_URL is set,
// on Postgres, each with a server that has its routes and one account.
func eachSessionDB(t *testing.T, test func(t *testing.T, s *Server, acct *testAccount)) {
	t.Helper()
	run := func(t *testing.T, s *Server) {
		s.evtman = s.newTestEvtman(t)
		s.echo = echo.New()
		s.echo.Validator = newTestValidator()
		s.addRoutes()
		test(t, s, s.createTestAccount(t, "alice.pds.test"))
	}
	t.Run("sqlite", func(t *testing.T) { run(t, newTestServer(t)) })
	t.Run("postgres", func(t *testing.T) {
		pg := postgresTestDB(t)
		s := newTestServer(t)
		s.db = db.NewDB(pg)
		if err := s.Migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
		run(t, s)
	})
}

func mustCreateSession(t *testing.T, s *Server, did string) *Session {
	t.Helper()
	sess, err := s.createSession(context.Background(), &mustRepoActor(t, s, did).Repo)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

// bearer calls a method with a session token and returns the status and body.
func bearer(s *Server, verb, method, token string) (int, map[string]any) {
	r := httptest.NewRequest(verb, "/xrpc/"+method, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return w.Code, body
}

func getSession(s *Server, access string) (int, map[string]any) {
	return bearer(s, http.MethodGet, "com.atproto.server.getSession", access)
}

func refresh(s *Server, token string) (int, *Session, map[string]any) {
	code, body := bearer(s, http.MethodPost, "com.atproto.server.refreshSession", token)
	access, _ := body["accessJwt"].(string)
	next, _ := body["refreshJwt"].(string)
	return code, &Session{AccessToken: access, RefreshToken: next}, body
}

func tokenClaims(t *testing.T, token string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	if _, _, err := new(jwt.Parser).ParseUnverified(token, claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func lifetime(t *testing.T, token string) time.Duration {
	c := tokenClaims(t, token)
	return time.Duration(c["exp"].(float64)-c["iat"].(float64)) * time.Second
}

// An app that loses the answer to a refresh, or has two tabs that refresh at
// once, uses a refresh token twice. Both uses have to work, and lead to one
// next token.
func TestRefreshTokenCanBeReused(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		first := mustCreateSession(t, s, acct.Did)
		code, second, body := refresh(s, first.RefreshToken)
		if code != 200 {
			t.Fatalf("refresh: %d %v", code, body)
		}
		code, again, body := refresh(s, first.RefreshToken)
		if code != 200 {
			t.Fatalf("second use of a refresh token: %d %v", code, body)
		}
		if a, b := tokenClaims(t, second.RefreshToken)["jti"], tokenClaims(t, again.RefreshToken)["jti"]; a != b {
			t.Fatalf("the uses gave different tokens: %v and %v", a, b)
		}
		for i, sess := range []*Session{second, again} {
			if code, third, body := refresh(s, sess.RefreshToken); code != 200 {
				t.Fatalf("refresh with token %d: %d %v", i, code, body)
			} else if code, body := getSession(s, third.AccessToken); code != 200 {
				t.Fatalf("access after refresh with token %d: %d %v", i, code, body)
			}
		}
	})
}

// Requests already under way when an app refreshes carry the old access token.
func TestAccessTokenOutlivesRefresh(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		first := mustCreateSession(t, s, acct.Did)
		code, second, body := refresh(s, first.RefreshToken)
		if code != 200 {
			t.Fatalf("refresh: %d %v", code, body)
		}
		for i, token := range []string{first.AccessToken, second.AccessToken} {
			if code, body := getSession(s, token); code != 200 {
				t.Fatalf("access token %d after a refresh: %d %v", i, code, body)
			}
		}
	})
}

func TestSessionTokenLifetimes(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		first := mustCreateSession(t, s, acct.Did)
		_, second, _ := refresh(s, first.RefreshToken)
		for _, sess := range []*Session{first, second} {
			if got := lifetime(t, sess.AccessToken); got != 2*time.Hour {
				t.Errorf("access token lives %v, want 2h", got)
			}
			if got := lifetime(t, sess.RefreshToken); got != 90*24*time.Hour {
				t.Errorf("refresh token lives %v, want 90 days", got)
			}
		}
	})
}

// Any number of refreshes at once succeed and agree on the next token.
func TestConcurrentRefreshesAgree(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		const clients, rounds = 16, 5
		token := mustCreateSession(t, s, acct.Did).RefreshToken
		for round := range rounds {
			results := make([]*Session, clients)
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := range clients {
				wg.Go(func() {
					<-start
					code, next, body := refresh(s, token)
					if code != 200 {
						t.Errorf("round %d: refresh: %d %v", round, code, body)
						return
					}
					if code, body := getSession(s, next.AccessToken); code != 200 {
						t.Errorf("round %d: access with the new token: %d %v", round, code, body)
					}
					results[i] = next
				})
			}
			close(start)
			wg.Wait()
			if t.Failed() {
				return
			}
			jtis := map[any]bool{}
			for _, r := range results {
				jtis[tokenClaims(t, r.RefreshToken)["jti"]] = true
			}
			if len(jtis) != 1 {
				t.Fatalf("round %d: %d clients were given %d different tokens", round, clients, len(jtis))
			}
			token = results[round%clients].RefreshToken
		}
	})
}

// Signing out ends every token of the session, whichever refresh token is used
// for it, and however often it was refreshed.
func TestSignOutEndsWholeSession(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		for _, with := range []string{"first", "last"} {
			t.Run(with, func(t *testing.T) {
				other := mustCreateSession(t, s, acct.Did)
				first := mustCreateSession(t, s, acct.Did)
				_, second, _ := refresh(s, first.RefreshToken)
				_, last, _ := refresh(s, second.RefreshToken)
				token := map[string]string{"first": first.RefreshToken, "last": last.RefreshToken}[with]
				for range 2 { // a second time changes nothing
					if code, body := bearer(s, http.MethodPost, "com.atproto.server.deleteSession", token); code != 200 {
						t.Fatalf("deleteSession: %d %v", code, body)
					}
				}
				expectEnded(t, s, "ExpiredToken", first, second, last)
				if code, body := getSession(s, other.AccessToken); code != 200 {
					t.Fatalf("another session after signing out: %d %v", code, body)
				}
				if code, _, body := refresh(s, other.RefreshToken); code != 200 {
					t.Fatalf("another session's refresh after signing out: %d %v", code, body)
				}
			})
		}
	})
}

// An access token is no more than leave to call methods for two hours. As in
// the reference PDS it can't end the session.
func TestSignOutNeedsRefreshToken(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		for what, sess := range map[string]*Session{
			"an app's":                      logInSession(t, s, acct.Handle, addAppPassword(t, s, acct.Did, "app", false)),
			"a session":                     mustCreateSession(t, s, acct.Did),
			"one from before the upgrade":   legacy{s}.signIn(t, acct.Did, accessScope, time.Now()),
			"one that ended, as it happens": legacy{s}.signIn(t, acct.Did, accessScope, time.Now().Add(-8*24*time.Hour)),
		} {
			mustMigrate(t, s)
			code, body := bearer(s, http.MethodPost, "com.atproto.server.deleteSession", sess.AccessToken)
			expectError(t, what, code, body, 400, "InvalidToken", "Token could not be verified")
			if !strings.Contains(what, "ended") {
				expectLive(t, s, what, sess)
			}
		}
	})
}

// expectEnded checks that none of the tokens works any more, and how they are
// refused: access tokens with the first of names, refresh tokens with the last.
func expectEnded(t *testing.T, s *Server, names string, sessions ...*Session) {
	t.Helper()
	access, refreshed, ok := strings.Cut(names, " ")
	if !ok {
		refreshed = access
	}
	for i, sess := range sessions {
		if code, body := getSession(s, sess.AccessToken); code < 400 || body["error"] != access {
			t.Errorf("access token %d: %d %v, want %s", i, code, body, access)
		}
		if code, _, body := refresh(s, sess.RefreshToken); code < 400 || body["error"] != refreshed {
			t.Errorf("refresh token %d: %d %v, want %s", i, code, body, refreshed)
		}
	}
}

// A refresh that races a sign-out may win or lose, but it can't leave a
// session that outlives it.
func TestSignOutBeatsConcurrentRefresh(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		for range 20 {
			first := mustCreateSession(t, s, acct.Did)
			var got []*Session
			var mu sync.Mutex
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					token := first.RefreshToken
					for range 3 {
						code, next, body := refresh(s, token)
						if code != 200 {
							if body["error"] != "ExpiredToken" {
								t.Errorf("refresh during a sign-out: %d %v", code, body)
							}
							return
						}
						mu.Lock()
						got = append(got, next)
						mu.Unlock()
						token = next.RefreshToken
					}
				})
			}
			wg.Go(func() {
				if code, body := bearer(s, http.MethodPost, "com.atproto.server.deleteSession", first.RefreshToken); code != 200 {
					t.Errorf("deleteSession: %d %v", code, body)
				}
			})
			wg.Wait()
			expectEnded(t, s, "ExpiredToken", append(got, first)...)
			if t.Failed() {
				return
			}
		}
	})
}

// A sign-in has read the account before it begins the session. If the account is
// taken down in between, or its password changed, the session is over before it
// begins, and stays so when the takedown is lifted.
func TestRevocationBeatsSignInUnderWay(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		ctx := context.Background()
		for what, revoke := range map[string]func() error{
			"a password reset": func() error { return s.db.ResetPassword(ctx, acct.Did, "hash", nil) },
			"a takedown that was lifted": func() error {
				if err := s.setRepoTakedown(ctx, acct.Did, true, nil); err != nil {
					return err
				}
				return s.setRepoTakedown(ctx, acct.Did, false, nil)
			},
		} {
			before := mustRepoActor(t, s, acct.Did)
			if err := revoke(); err != nil {
				t.Fatal(err)
			}
			sess, err := s.createSession(ctx, &before.Repo)
			if err != nil {
				t.Fatal(err)
			}
			t.Log(what)
			expectEnded(t, s, "ExpiredToken", sess)
		}
	})
}

// The token of an account that is gone or taken down gets the reference PDS's
// answer, which depends on the method.
func TestSessionOfAccountInSpecialState(t *testing.T) {
	type answer struct {
		code       int
		name, text string
	}
	takendown := answer{401, "AccountTakedown", "Account has been taken down"}
	deleted := answer{403, "AccountNotFound", "Account not found"}
	// With %s for the account's DID. A method without a line for a state gets the
	// answer above.
	methods := map[string]struct{ takendown, deleted answer }{
		"GET app.bsky.actor.getPreferences":          {deleted: answer{400, "NotFound", "Repo not found"}},
		"POST app.bsky.actor.putPreferences":         {},
		"GET app.bsky.feed.getTimeline":              {},
		"POST com.atproto.repo.createRecord":         {},
		"POST com.atproto.repo.uploadBlob":           {},
		"GET com.atproto.repo.listMissingBlobs":      {deleted: answer{400, "NotFound", "Repo not found"}},
		"POST com.atproto.identity.updateHandle":     {},
		"GET com.atproto.server.checkAccountStatus":  {deleted: answer{400, "NotFound", "Repo not found"}},
		"GET com.atproto.server.getServiceAuth":      {},
		"POST com.atproto.server.createAppPassword":  {},
		"GET com.atproto.space.getSpace":             {deleted: answer{400, "NotFound", "Repo not found"}},
		"GET com.atproto.space.listSpaces":           {deleted: answer{400, "NotFound", "Repo not found"}},
		"GET com.atproto.space.getRecord":            {deleted: answer{400, "RepoNotFound", "Could not find repo for DID: did:plc:other"}},
		"GET com.atproto.space.getRepo":              {deleted: answer{400, "RepoNotFound", "Could not find repo for DID: %s"}},
		"POST com.atproto.space.createRecord":        {},
		"GET com.atproto.sync.getRepo":               {deleted: answer{400, "RepoNotFound", "Could not find repo for DID: %s"}},
		"GET com.atproto.sync.getLatestCommit":       {},
		"GET com.atproto.memberspace.listMembers":    {deleted: answer{400, "NotAuthorized", "Not the space authority"}},
		"POST com.atproto.server.deactivateAccount":  {deleted: answer{400, "InvalidRequest", "Account not found"}},
		"POST com.atproto.server.refreshSession":     {deleted: answer{400, "InvalidRequest", "Could not find user info for account: %s"}},
		"POST com.atproto.identity.signPlcOperation": {},
		"POST com.atproto.identity.requestPlcOperationSignature": {
			deleted: answer{400, "InvalidRequest", "account not found"},
		},
		"GET com.atproto.server.getSession": {
			takendown: answer{400, "InvalidRequest", "Could not find user info for account: %s"},
			deleted:   answer{400, "InvalidRequest", "Could not find user info for account: %s"},
		},
		"POST com.atproto.server.activateAccount": {takendown: answer{400, "AccountNotFound", "user not found"}},
	}
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		sess := mustCreateSession(t, s, acct.Did)
		check := func(state string, want func(method string) answer) {
			t.Helper()
			for method := range methods {
				verb, nsid, _ := strings.Cut(method, " ")
				target := nsid
				switch { // a query is checked before the token
				case nsid == "com.atproto.server.getServiceAuth":
					target += "?aud=did:web:other.test"
				case nsid == "com.atproto.sync.getRepo":
					target += "?did=" + acct.Did
				case nsid == "com.atproto.sync.getLatestCommit":
					target += "?did=did:plc:other"
				case nsid == "com.atproto.memberspace.listMembers":
					target += "?space=at:space/did:plc:other/com.example.s/self"
				case verb == http.MethodGet && strings.Contains(nsid, "space.") && nsid != "com.atproto.space.listSpaces":
					target += "?space=at:space/" + acct.Did + "/com.example.s/self"
				}
				switch nsid {
				case "com.atproto.space.getRecord":
					target += "&repo=did:plc:other&collection=com.example.r&rkey=self"
				case "com.atproto.space.getRepo":
					target += "&repo=" + acct.Did
				}
				token := sess.AccessToken
				if nsid == "com.atproto.server.refreshSession" {
					token = sess.RefreshToken
				}
				w := want(method)
				w.text = strings.ReplaceAll(w.text, "%s", acct.Did)
				if code, body := bearer(s, verb, target, token); code != w.code || body["error"] != w.name || body["message"] != w.text {
					t.Errorf("%s, %s: %d %v, want %v", state, method, code, body, w)
				}
			}
		}
		pick := func(special, usual answer) answer {
			if special.code != 0 {
				return special
			}
			return usual
		}
		if err := s.setRepoTakedown(context.Background(), acct.Did, true, nil); err != nil {
			t.Fatal(err)
		}
		check("taken down", func(m string) answer { return pick(methods[m].takendown, takendown) })
		if err := s.setRepoTakedown(context.Background(), acct.Did, false, nil); err != nil {
			t.Fatal(err)
		}
		check("restored", func(string) answer { return answer{400, "ExpiredToken", "Token has been revoked"} })
		mustExec(t, s, "DELETE FROM repos WHERE did = ?", acct.Did)
		mustExec(t, s, "DELETE FROM actors WHERE did = ?", acct.Did)
		check("deleted", func(m string) answer { return pick(methods[m].deleted, deleted) })
	})
}

// A password reset and a takedown end access at once, not when the access
// tokens expire.
func TestRevocationIsImmediate(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		ctx := context.Background()
		first := mustCreateSession(t, s, acct.Did)
		_, second, _ := refresh(s, first.RefreshToken)
		if err := s.db.ResetPassword(ctx, acct.Did, "hash", nil); err != nil {
			t.Fatal(err)
		}
		expectEnded(t, s, "ExpiredToken", first, second)

		first = mustCreateSession(t, s, acct.Did)
		_, second, _ = refresh(s, first.RefreshToken)
		if err := s.setRepoTakedown(ctx, acct.Did, true, nil); err != nil {
			t.Fatal(err)
		}
		expectEnded(t, s, "InvalidRequest AccountTakedown", first, second)
		if err := s.setRepoTakedown(ctx, acct.Did, false, nil); err != nil {
			t.Fatal(err)
		}
		expectEnded(t, s, "ExpiredToken", first, second)
	})
}

// What the clients act on is the error's name: the official one refreshes when
// it sees ExpiredToken, and drops the session if refreshing gives it back.
func TestSessionTokenErrors(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		sess := mustCreateSession(t, s, acct.Did)
		forged := func(token string) string {
			return token[:strings.LastIndexByte(token, '.')+1] + strings.Repeat("A", 86)
		}
		altered := func(token, claim string, value any) string {
			claims := jwt.MapClaims(tokenClaims(t, token))
			claims[claim] = value
			signed, err := s.signSessionToken(claims)
			if err != nil {
				t.Fatal(err)
			}
			return signed
		}
		for _, tc := range []struct {
			what, verb, method, token string
			code                      int
			name, message             string
		}{
			{"refresh with an access token", "POST", "refreshSession", sess.AccessToken, 400, "InvalidToken", "Token could not be verified"},
			{"access with a refresh token", "GET", "getSession", sess.RefreshToken, 400, "InvalidToken", "Token could not be verified"},
			{"forged access token", "GET", "getSession", forged(sess.AccessToken), 400, "InvalidToken", "Token could not be verified"},
			{"forged refresh token", "POST", "refreshSession", forged(sess.RefreshToken), 400, "InvalidToken", "Token could not be verified"},
			{"another server's access token", "GET", "getSession", altered(sess.AccessToken, "aud", "did:web:other.test"), 400, "InvalidToken", "Token could not be verified"},
			{"another server's refresh token", "POST", "refreshSession", altered(sess.RefreshToken, "aud", "did:web:other.test"), 400, "InvalidToken", "Token could not be verified"},
			{"sign-out from another server", "POST", "deleteSession", altered(sess.RefreshToken, "aud", "did:web:other.test"), 400, "InvalidToken", "Token could not be verified"},
			{"access with another scope", "GET", "getSession", altered(sess.AccessToken, "scope", "x"), 400, "InvalidToken", "Bad token scope"},
			{"sign-out with another scope", "POST", "deleteSession", altered(sess.AccessToken, "scope", "x"), 400, "InvalidToken", "Token could not be verified"},
			{"a token bound to a key", "GET", "getSession", altered(sess.AccessToken, "cnf", map[string]any{"jkt": "x"}), 400, "InvalidToken", "Malformed token"},
			{"not a token", "GET", "getSession", "x", 400, "InvalidToken", "Token could not be verified"},
			{"refresh with no token", "POST", "refreshSession", "x", 400, "InvalidToken", "Token could not be verified"},
			{"sign-out with a forged token", "POST", "deleteSession", forged(sess.RefreshToken), 400, "InvalidToken", "Token could not be verified"},
		} {
			code, body := bearer(s, tc.verb, "com.atproto.server."+tc.method, tc.token)
			if code != tc.code || body["error"] != tc.name || body["message"] != tc.message {
				t.Errorf("%s: %d %v, want %d %s %q", tc.what, code, body, tc.code, tc.name, tc.message)
			}
		}
		if code, _, body := refresh(s, sess.RefreshToken); code != 200 {
			t.Fatalf("the session itself: %d %v", code, body)
		}
	})
}

// The server's clock may be set back after a token was issued. That is no
// reason to sign anyone out, and the reference PDS doesn't.
func TestSessionTokenIssuedInTheFuture(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		sess := mustCreateSession(t, s, acct.Did)
		for _, token := range []*string{&sess.AccessToken, &sess.RefreshToken} {
			claims := jwt.MapClaims(tokenClaims(t, *token))
			claims["iat"] = time.Now().Add(time.Hour).Unix()
			signed, err := s.signSessionToken(claims)
			if err != nil {
				t.Fatal(err)
			}
			*token = signed
		}
		expectLive(t, s, "session begun in the future", sess)
	})
}

// The official client calls getSession after a refresh that doesn't say these.
func TestRefreshSessionReturnsEmail(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		mustExec(t, s, "UPDATE repos SET email_confirmed_at = ? WHERE did = ?", time.Now().UTC(), acct.Did)
		other := s.createTestAccount(t, "other.test")
		sess := mustCreateSession(t, s, acct.Did)
		for _, tc := range []struct {
			factor string
			set    func(did, typ string)
			want   bool
		}{
			{"none", func(did, _ string) {}, false},
			{"another account's", func(string, string) { s.addTOTP(t, other.Did) }, false},
			{"an authenticator", func(did, _ string) { s.addTOTP(t, did) }, true},
			{"two", func(did, _ string) { s.addTOTP(t, did) }, true},
			{"none again", func(did, _ string) { mustExec(t, s, "DELETE FROM two_factor_credentials WHERE did = ?", did) }, false},
			{"email", func(did, typ string) { mustExec(t, s, "UPDATE repos SET two_factor_type = ? WHERE did = ?", typ, did) }, true},
		} {
			tc.set(acct.Did, string(models.TwoFactorTypeEmail))
			code, next, body := refresh(s, sess.RefreshToken)
			if code != 200 {
				t.Fatalf("%s: refresh: %d %v", tc.factor, code, body)
			}
			sess = next
			_, want := getSession(s, next.AccessToken)
			delete(body, "accessJwt")
			delete(body, "refreshJwt")
			if fmt.Sprint(body) != fmt.Sprint(want) {
				t.Fatalf("%s: refreshSession says\n%v, getSession\n%v", tc.factor, body, want)
			}
			if want["email"] != acct.Email || want["emailConfirmed"] != true || want["emailAuthFactor"] != tc.want {
				t.Fatalf("%s: getSession: %v", tc.factor, want)
			}
		}
	})
}
