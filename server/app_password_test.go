package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"golang.org/x/crypto/bcrypt"
)

// callJSON calls a procedure with a JSON body and a session token.
func callJSON(s *Server, method, token, body string) (int, map[string]any) {
	w := serve(s, http.MethodPost, "/xrpc/"+method, body, map[string]string{"Authorization": "Bearer " + token})
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func createAppPassword(t *testing.T, s *Server, access, name string, privileged bool) string {
	t.Helper()
	code, body := callJSON(s, "com.atproto.server.createAppPassword", access, fmt.Sprintf(`{"name":%q,"privileged":%v}`, name, privileged))
	if code != 200 {
		t.Fatalf("createAppPassword: %d %v", code, body)
	}
	return body["password"].(string)
}

// addAppPassword is createAppPassword with a hash that is quick to compare.
func addAppPassword(t *testing.T, s *Server, did, name string, privileged bool) string {
	t.Helper()
	secret := strings.ToLower(helpers.RandomVarchar(16))
	secret = strings.Join([]string{secret[:4], secret[4:8], secret[8:12], secret[12:]}, "-")
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Create(context.Background(), &models.AppPassword{
		Did: did, Name: name, PasswordHash: string(hash), Tag: appPasswordTag(did, secret), Privileged: privileged, CreatedAt: time.Now().UTC(),
	}, nil).Error; err != nil {
		t.Fatal(err)
	}
	return secret
}

func logInSession(t *testing.T, s *Server, identifier, password string) *Session {
	t.Helper()
	code, body := logIn(s, identifier, password)
	if code != 200 {
		t.Fatalf("createSession: %d %v", code, body)
	}
	return &Session{AccessToken: body["accessJwt"].(string), RefreshToken: body["refreshJwt"].(string)}
}

func TestAppPasswords(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		main := mustCreateSession(t, s, acct.Did)
		list := func(token string) string {
			code, body := bearer(s, http.MethodGet, "com.atproto.server.listAppPasswords", token)
			if code != 200 {
				t.Fatalf("listAppPasswords: %d %v", code, body)
			}
			var names []string
			for _, p := range body["passwords"].([]any) {
				p := p.(map[string]any)
				if _, ok := p["password"]; ok {
					t.Error("the list shows a password")
				}
				names = append(names, fmt.Sprintf("%v:%v", p["name"], p["privileged"]))
			}
			return strings.Join(names, " ")
		}
		if got := list(main.AccessToken); got != "" {
			t.Fatalf("before any is made: %q", got)
		}

		code, body := callJSON(s, "com.atproto.server.createAppPassword", main.AccessToken, `{"name":"first"}`)
		if code != 200 || body["name"] != "first" || body["privileged"] != false {
			t.Fatalf("createAppPassword: %d %v", code, body)
		}
		first := body["password"].(string)
		if !regexp.MustCompile(`^([a-z2-7]{4}-){3}[a-z2-7]{4}$`).MatchString(first) {
			t.Fatalf("app password %q", first)
		}
		if at, err := time.Parse("2006-01-02T15:04:05.000Z", body["createdAt"].(string)); err != nil || time.Since(at).Abs() > time.Minute {
			t.Fatalf("createdAt %v", body["createdAt"])
		}
		time.Sleep(2 * time.Millisecond)
		second := addAppPassword(t, s, acct.Did, "second", true)
		if got := list(main.AccessToken); got != "second:true first:false" {
			t.Fatalf("listed %q, want the newest first", got)
		}
		code, body = callJSON(s, "com.atproto.server.createAppPassword", main.AccessToken, `{"name":"first"}`)
		expectError(t, "a name in use", code, body, 400, "InvalidRequest", "there is already an app password with this name")

		for password, scope := range map[string]string{first: "com.atproto.appPass", second: "com.atproto.appPassPrivileged"} {
			sess := logInSession(t, s, acct.Handle, password)
			if got := tokenClaims(t, sess.AccessToken)["scope"]; got != scope {
				t.Errorf("scope %v, want %s", got, scope)
			}
			next := expectLive(t, s, "session with an app password", sess)
			if got := tokenClaims(t, next.AccessToken)["scope"]; got != scope {
				t.Errorf("scope after a refresh %v, want %s", got, scope)
			}
		}
		logInSession(t, s, acct.Did, second)
		logInSession(t, s, acct.Email, second)
		code, body = logIn(s, acct.Handle, strings.ToUpper(first))
		expectError(t, "an app password in upper case", code, body, 401, "AuthenticationRequired", "Invalid identifier or password")
		other := s.createTestAccount(t, "other.pds.test")
		code, body = logIn(s, other.Handle, first)
		expectError(t, "another account's app password", code, body, 401, "AuthenticationRequired", "Invalid identifier or password")

		// An app may revoke any of them. That ends the sessions begun with it,
		// access tokens included, and no others.
		first = addAppPassword(t, s, acct.Did, "third", false)
		firsts, again := logInSession(t, s, acct.Handle, first), logInSession(t, s, acct.Handle, first)
		_, firstsNext, _ := refresh(s, firsts.RefreshToken)
		seconds := logInSession(t, s, acct.Handle, second)
		for range 2 { // the second time there is nothing to revoke
			if code, body := callJSON(s, "com.atproto.server.revokeAppPassword", seconds.AccessToken, `{"name":"third"}`); code != 200 {
				t.Fatalf("revokeAppPassword: %d %v", code, body)
			}
		}
		expectEnded(t, s, "ExpiredToken", firsts, firstsNext, again)
		code, body = logIn(s, acct.Handle, first)
		expectError(t, "a revoked app password", code, body, 401, "AuthenticationRequired", "Invalid identifier or password")
		expectLive(t, s, "session with the other app password", seconds)
		expectLive(t, s, "session with the account's password", main)
		if got := list(main.AccessToken); got != "second:true first:false" {
			t.Fatalf("listed %q after revoking one", got)
		}
		if n := countRows(t, s, "SELECT COUNT(*) FROM session_refresh_tokens WHERE session_id NOT IN (SELECT id FROM sessions)"); n != 0 {
			t.Errorf("%d refresh tokens have no session", n)
		}
	})
}

// The name is only a label, but has to be one the database can hold.
func TestAppPasswordNames(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		main := mustCreateSession(t, s, acct.Did)
		for _, name := range []string{"", "名前 ", strings.Repeat("x", maxAppPasswordName)} {
			createAppPassword(t, s, main.AccessToken, name, false)
		}
		code, body := callJSON(s, "com.atproto.server.createAppPassword", main.AccessToken, `{"name":"`+strings.Repeat("x", maxAppPasswordName+1)+`"}`)
		expectError(t, "a long name", code, body, 400, "InvalidRequest", "name is too long")
		code, body = callJSON(s, "com.atproto.server.createAppPassword", main.AccessToken, `{}`)
		expectError(t, "no name", code, body, 400, "InvalidRequest", `Missing required key "name" at $`)
	})
}

// A new password, or a takedown, ends the sessions begun with app passwords
// too. The app passwords stay, as in the reference, but don't open an account
// that is taken down.
func TestAppPasswordsOutliveTheAccounts(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		ctx := context.Background()
		app := addAppPassword(t, s, acct.Did, "app", false)
		sess := logInSession(t, s, acct.Handle, app)
		if err := s.db.ResetPassword(ctx, acct.Did, "hash", nil); err != nil {
			t.Fatal(err)
		}
		expectEnded(t, s, "ExpiredToken", sess)

		sess = logInSession(t, s, acct.Handle, app)
		if err := s.setRepoTakedown(ctx, acct.Did, true, nil); err != nil {
			t.Fatal(err)
		}
		expectEnded(t, s, "InvalidRequest AccountTakedown", sess)
		for _, extra := range []string{`"allowTakendown":false`, `"allowTakendown":true`} {
			code, body := logIn(s, acct.Handle, app, extra)
			expectError(t, "signing in to a taken-down account, "+extra, code, body, 401, "AuthenticationRequired", "Invalid identifier or password")
		}
		if err := s.setRepoTakedown(ctx, acct.Did, false, nil); err != nil {
			t.Fatal(err)
		}
		logInSession(t, s, acct.Handle, app)
	})
}

// An app password needs no code. One that is sent along is refused whatever it
// is, and leaves alone the account's lockout and the code in its owner's mail.
func TestAppPasswordSecondFactor(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		app := addAppPassword(t, s, acct.Did, "app", false)
		code, body := logIn(s, acct.Handle, app, `"authFactorToken":"ABCDE-FGHIJ"`)
		expectError(t, "a code the account doesn't use", code, body, 400, "InvalidToken", "Token is invalid")

		mustExec(t, s, "UPDATE repos SET two_factor_type = ? WHERE did = ?", models.TwoFactorTypeEmail, acct.Did)
		logInSession(t, s, acct.Handle, app)
		code, body = logIn(s, acct.Handle, app, `"authFactorToken":" "`)
		expectError(t, "a blank code", code, body, 400, "InvalidToken", "Token is invalid")
		if s.twoFactorCode(t, acct.Did) != nil {
			t.Error("signing in with an app password sent a code")
		}
		code, body = logIn(s, acct.Handle, acct.Password)
		expectError(t, "the account's password", code, body, 401, "AuthFactorTokenRequired", "A sign in code has been sent to your email address")

		mailed := *s.twoFactorCode(t, acct.Did)
		for _, sent := range append(slices.Repeat([]string{"KKKKK-KKKKK"}, maxSecondFactorAttempts+1), " ", "", mailed) {
			code, body = logIn(s, acct.Handle, app, fmt.Sprintf(`"authFactorToken":%q`, sent))
			if sent == "" {
				if code != 200 {
					t.Errorf("an empty code, which is none: %d %v", code, body)
				}
				continue
			}
			expectError(t, fmt.Sprintf("code %q with an app password", sent), code, body, 400, "InvalidToken", "Token is invalid")
		}
		repo := mustRepoActor(t, s, acct.Did).Repo
		if repo.TwoFactorFailedAttempts != 0 || repo.TwoFactorLockedUntil != nil {
			t.Errorf("%d failed attempts, locked until %v", repo.TwoFactorFailedAttempts, repo.TwoFactorLockedUntil)
		}
		if code, body := logIn(s, acct.Handle, acct.Password, fmt.Sprintf(`"authFactorToken":%q`, mailed)); code != 200 {
			t.Errorf("the owner, with the code from their mail: %d %v", code, body)
		}
	})
}

// Attempts with app passwords count against the same limits as any others.
func TestAppPasswordSignInIsLimited(t *testing.T) {
	s, _ := setupRefreshTest(t)
	acct := s.createTestAccount(t, "limited.pds.test")
	app := addAppPassword(t, s, acct.Did, "app", false)
	for i := range 1000 {
		code, body := logIn(s, acct.Handle, "aaaa-bbbb-cccc-dddd")
		if code == http.StatusTooManyRequests {
			if code, _ := logIn(s, acct.Handle, app); code != http.StatusTooManyRequests {
				t.Fatalf("the right app password over the limit: %d", code)
			}
			return
		}
		if code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d %v", i, code, body)
		}
	}
	t.Fatal("guessing app passwords is not limited")
}

// A wrong password costs one slow comparison, not one more for each app
// password: only what has the form of one is looked up, in its own account, and
// only those with the same tag are compared.
func TestAppPasswordLookup(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		ctx := context.Background()
		other := s.createTestAccount(t, "other.pds.test")
		if a, b := appPasswordTag(acct.Did, "abcd-efgh-ijkl-mnop"), appPasswordTag(acct.Did, "bbcd-efgh-ijkl-mnop"); a == b {
			t.Errorf("two app passwords have the tag %d", a)
		}
		// What each row would match if it were compared.
		for _, tc := range []struct {
			what, name, did, secret string
			tag                     int
			want                    bool
		}{
			{"an app password", "a", acct.Did, "abcd-efgh-ijkl-mnop", appPasswordTag(acct.Did, "abcd-efgh-ijkl-mnop"), true},
			{"another tag", "b", acct.Did, "bbcd-efgh-ijkl-mnop", appPasswordTag(acct.Did, "bbcd-efgh-ijkl-mnop") ^ 1, false},
			// A tag has 16 bits, so one that collides is easily found.
			{"another account's, whose tag is the same", "c", other.Did, "cbcd-efgh-ijkl-mnop", appPasswordTag(acct.Did, "cbcd-efgh-ijkl-mnop"), false},
			{"upper case", "d", acct.Did, "DBCD-EFGH-IJKL-MNOP", appPasswordTag(acct.Did, "DBCD-EFGH-IJKL-MNOP"), false},
			{"no dashes", "e", acct.Did, "ebcdxefghxijklxmnop", appPasswordTag(acct.Did, "ebcdxefghxijklxmnop"), false},
			{"too long", "f", acct.Did, "fbcd-efgh-ijkl-mnopq", appPasswordTag(acct.Did, "fbcd-efgh-ijkl-mnopq"), false},
			{"digits that base32 hasn't", "g", acct.Did, "0189-efgh-ijkl-mnop", appPasswordTag(acct.Did, "0189-efgh-ijkl-mnop"), false},
		} {
			hash, err := bcrypt.GenerateFromPassword([]byte(tc.secret), bcrypt.MinCost)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.db.Create(ctx, &models.AppPassword{Did: tc.did, Name: tc.name, PasswordHash: string(hash), Tag: tc.tag, CreatedAt: time.Now().UTC()}, nil).Error; err != nil {
				t.Fatal(err)
			}
			want := http.StatusUnauthorized
			if tc.want {
				want = http.StatusOK
			}
			if code, body := logIn(s, acct.Handle, tc.secret); code != want {
				t.Errorf("%s: %d %v, want %d", tc.what, code, body, want)
			}
		}
	})
}

// Hashing the new app password takes a while. If the session ends meanwhile,
// nothing is stored.
func TestCreateAppPasswordInAnEndedSession(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		ctx := context.Background()
		for _, tc := range []struct {
			what, name string
			end        func(sess *Session)
		}{
			{"signed out", "ExpiredToken", func(sess *Session) { mustEndSession(t, s, sess) }},
			{"new password", "ExpiredToken", func(*Session) {
				if err := s.db.ResetPassword(ctx, acct.Did, "hash", nil); err != nil {
					t.Fatal(err)
				}
			}},
			{"taken down", "AccountTakedown", func(*Session) {
				if err := s.setRepoTakedown(ctx, acct.Did, true, nil); err != nil {
					t.Fatal(err)
				}
			}},
			{"account deleted", "AccountNotFound", func(*Session) { mustExec(t, s, "DELETE FROM repos WHERE did = ?", acct.Did) }},
		} {
			sess := mustCreateSession(t, s, acct.Did)
			const route = "/xrpc/com.atproto.server.createAppPassword"
			c, rec := newRequestContext(http.MethodPost, route, `{"name":"late"}`, map[string]string{"Authorization": "Bearer " + sess.AccessToken})
			c.SetPath(route)
			h := s.handleLegacySessionMiddleware(s.handleOauthSessionMiddleware(func(e echo.Context) error {
				tc.end(sess)
				return s.handleCreateAppPassword(e)
			}))
			if err := h(c); err != nil {
				t.Fatal(err)
			}
			var body map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if rec.Code < 400 || body["error"] != tc.name {
				t.Errorf("%s: %d %v, want %s", tc.what, rec.Code, body, tc.name)
			}
			if n := countRows(t, s, "SELECT COUNT(*) FROM app_passwords"); n != 0 {
				t.Fatalf("%s: an app password was stored", tc.what)
			}
		}
	})
}

// A sign-in that races the revocation of its app password may win or lose, but
// doesn't leave a session that outlives it.
func TestRevokeAppPasswordBeatsConcurrentSignIn(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		ctx := context.Background()
		repo := mustRepoActor(t, s, acct.Did)
		for round := range 20 {
			name := fmt.Sprint(round)
			secret := addAppPassword(t, s, acct.Did, name, false)
			app, err := s.findAppPassword(ctx, "", acct.Did, secret)
			if err != nil || app == nil {
				t.Fatal(app, err)
			}
			var sessions []*Session
			var mu sync.Mutex
			var wg sync.WaitGroup
			for range 6 {
				wg.Go(func() {
					// What createSession does once it has compared the password,
					// so that they really meet.
					sess, err := s.beginSession(ctx, s.db, &repo.Repo, app.Scope(), app)
					if err == errAppPasswordRevoked {
						return
					}
					if err != nil {
						t.Error(err)
						return
					}
					if _, next, _ := refresh(s, sess.RefreshToken); next.RefreshToken != "" {
						mu.Lock()
						sessions = append(sessions, next)
						mu.Unlock()
					}
					mu.Lock()
					sessions = append(sessions, sess)
					mu.Unlock()
				})
			}
			wg.Go(func() {
				if err := s.revokeAppPassword(ctx, acct.Did, name); err != nil {
					t.Error(err)
				}
			})
			wg.Wait()
			expectEnded(t, s, "ExpiredToken", sessions...)
			if n := countRows(t, s, "SELECT COUNT(*) FROM sessions WHERE app_password = ?", name); n != 0 {
				t.Errorf("%d sessions outlived their app password", n)
			}
			if t.Failed() {
				return
			}
		}
	})
}

// What each method takes, from the reference PDS's auth options
// (packages/pds/src/api). full: only the account's own password. standard: an
// app password too. none: it isn't for access tokens. Some are methods that
// cocoon proxies, or doesn't have yet.
var appPasswordAccess = map[string]string{
	"com.atproto.identity.requestPlcOperationSignature": "full",
	"com.atproto.identity.signPlcOperation":             "full",
	"com.atproto.repo.importRepo":                       "full",
	"com.atproto.server.activateAccount":                "full",
	"com.atproto.server.createAppPassword":              "full",
	"com.atproto.server.deactivateAccount":              "full",
	"com.atproto.server.getAccountInviteCodes":          "full",
	"com.atproto.server.requestAccountDelete":           "full",
	"com.atproto.server.requestEmailUpdate":             "full",
	"com.atproto.server.updateEmail":                    "full",
	"com.atproto.space.applyWrites":                     "full",
	"com.atproto.space.clearRecords":                    "full",
	"com.atproto.space.createRecord":                    "full",
	"com.atproto.space.createSpace":                     "full",
	"com.atproto.space.deleteRecord":                    "full",
	"com.atproto.space.deleteSpace":                     "full",
	"com.atproto.space.exportSpaceMeta":                 "full",
	"com.atproto.space.getBlob":                         "full",
	"com.atproto.space.getDelegationToken":              "full",
	"com.atproto.space.getLatestCommit":                 "full",
	"com.atproto.space.getRecord":                       "full",
	"com.atproto.space.getRepo":                         "full",
	"com.atproto.space.getSpace":                        "full",
	"com.atproto.space.importRepo":                      "full",
	"com.atproto.space.importSpaceMeta":                 "full",
	"com.atproto.space.listBlobs":                       "full",
	"com.atproto.space.listRecords":                     "full",
	"com.atproto.space.listRepoOps":                     "full",
	"com.atproto.space.listSpaces":                      "full",
	"com.atproto.space.putRecord":                       "full",
	"com.atproto.space.removeWriter":                    "full",
	"com.atproto.space.updateSpace":                     "full",
	"com.atproto.memberspace.listMembers":               "full",
	"com.atproto.memberspace.putMembers":                "full",
	"com.atproto.memberspace.removeMembers":             "full",
	createAgentNSID:                                     "full", // Cocoon's own

	"app.bsky.actor.getPreferences":                     "standard",
	"app.bsky.actor.getProfile":                         "standard",
	"app.bsky.actor.getProfiles":                        "standard",
	"app.bsky.actor.putPreferences":                     "standard",
	"app.bsky.ageassurance.getState":                    "standard",
	"app.bsky.feed.getActorLikes":                       "standard",
	"app.bsky.feed.getAuthorFeed":                       "standard",
	"app.bsky.feed.getFeed":                             "standard",
	"app.bsky.feed.getPostThread":                       "standard",
	"app.bsky.feed.getTimeline":                         "standard",
	"app.bsky.notification.registerPush":                "standard",
	"app.bsky.notification.unregisterPush":              "standard",
	"com.atproto.identity.getRecommendedDidCredentials": "standard",
	"com.atproto.identity.submitPlcOperation":           "standard",
	"com.atproto.identity.updateHandle":                 "standard",
	"com.atproto.repo.applyWrites":                      "standard",
	"com.atproto.repo.createRecord":                     "standard",
	"com.atproto.repo.deleteRecord":                     "standard",
	"com.atproto.repo.listMissingBlobs":                 "standard",
	"com.atproto.repo.putRecord":                        "standard",
	"com.atproto.repo.uploadBlob":                       "standard",
	"com.atproto.server.checkAccountStatus":             "standard",
	"com.atproto.server.confirmEmail":                   "standard",
	"com.atproto.server.getServiceAuth":                 "standard",
	"com.atproto.server.getSession":                     "standard",
	"com.atproto.server.listAppPasswords":               "standard",
	"com.atproto.server.requestEmailConfirmation":       "standard",
	"com.atproto.server.revokeAppPassword":              "standard",
	"com.atproto.temp.checkSignupQueue":                 "standard",
	// Reads of the caller's own repo while it is inactive.
	"com.atproto.sync.getBlob":         "standard",
	"com.atproto.sync.getBlocks":       "standard",
	"com.atproto.sync.getCheckout":     "standard",
	"com.atproto.sync.getHead":         "standard",
	"com.atproto.sync.getLatestCommit": "standard",
	"com.atproto.sync.getRecord":       "standard",
	"com.atproto.sync.getRepo":         "standard",
	"com.atproto.sync.listBlobs":       "standard",
	// The service proxy, for a method that needs no privilege.
	"*": "standard",

	"_health":                                    "none",
	"com.atproto.admin.getSubjectStatus":         "none",
	"com.atproto.admin.deleteAccount":            "none",
	"com.atproto.admin.disableAccountInvites":    "none",
	"com.atproto.admin.disableInviteCodes":       "none",
	"com.atproto.admin.enableAccountInvites":     "none",
	"com.atproto.admin.getAccountInfo":           "none",
	"com.atproto.admin.getAccountInfos":          "none",
	"com.atproto.admin.getInviteCodes":           "none",
	"com.atproto.admin.sendEmail":                "none",
	"com.atproto.admin.updateAccountEmail":       "none",
	"com.atproto.admin.updateAccountHandle":      "none",
	"com.atproto.admin.updateAccountPassword":    "none",
	"com.atproto.admin.updateSubjectStatus":      "none",
	"com.atproto.identity.resolveHandle":         "none",
	"com.atproto.label.queryLabels":              "none",
	"com.atproto.repo.describeRepo":              "none",
	"com.atproto.repo.getRecord":                 "none",
	"com.atproto.repo.listRecords":               "none",
	"com.atproto.server.createAccount":           "none",
	"com.atproto.server.createInviteCode":        "none",
	"com.atproto.server.createInviteCodes":       "none",
	"com.atproto.server.createSession":           "none",
	"com.atproto.server.deleteAccount":           "none",
	"com.atproto.server.deleteSession":           "none",
	"com.atproto.server.describeServer":          "none",
	"com.atproto.server.refreshSession":          "none",
	"com.atproto.server.requestPasswordReset":    "none",
	"com.atproto.server.reserveKemKey":           "none",
	"com.atproto.server.reserveSigningKey":       "none",
	"com.atproto.server.resetPassword":           "none",
	"com.atproto.space.authorizeSpaceSync":       "none",
	"com.atproto.space.listWriters":              "none",
	"com.atproto.space.notifyCredentialsRevoked": "none",
	"com.atproto.space.notifyRepoUpdate":         "none",
	"com.atproto.sync.getRepoStatus":             "none",
	"com.atproto.sync.listRepos":                 "none",
	"com.atproto.sync.subscribeRepos":            "none",
}

// Every method is in the table, so a new one can't be opened to app passwords
// by oversight, and lets in the sessions the table says.
func TestAppPasswordAccess(t *testing.T) {
	s, acct := endpointTestServer(t)
	main := mustCreateSession(t, s, acct.Did)
	tokens := map[string]string{
		"account":    main.AccessToken,
		"app":        logInSession(t, s, acct.Handle, addAppPassword(t, s, acct.Did, "app", false)).AccessToken,
		"privileged": logInSession(t, s, acct.Handle, addAppPassword(t, s, acct.Did, "privileged", true)).AccessToken,
	}
	// reaches runs only the middlewares, so that the table doesn't depend on
	// what each handler makes of an empty request.
	reaches := func(route, path, token string) (bool, *httptest.ResponseRecorder) {
		c, rec := newRequestContext(http.MethodPost, path, "", map[string]string{"Authorization": "Bearer " + token})
		c.SetPath(route)
		reached := false
		h := s.handleLegacySessionMiddleware(s.handleOauthSessionMiddleware(func(echo.Context) error { reached = true; return nil }))
		if err := h(c); err != nil {
			t.Fatal(err)
		}
		return reached, rec
	}
	expect := func(route, path, session, refusal string) {
		t.Helper()
		reached, rec := reaches(route, path, tokens[session])
		if refusal == "" {
			if !reached {
				t.Errorf("%s with the %s session: %d %s, want it let in", path, session, rec.Code, rec.Body)
			}
			return
		}
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		expectError(t, path+" with the "+session+" session", rec.Code, body, 400, "InvalidToken", refusal)
	}

	seen := map[string]bool{}
	for _, r := range s.echo.Routes() {
		method, ok := strings.CutPrefix(r.Path, "/xrpc/")
		if !ok || seen[method] {
			continue
		}
		seen[method] = true
		path := r.Path
		if method == "*" {
			path = "/xrpc/app.bsky.feed.getTimeline"
		}
		switch access := appPasswordAccess[method]; access {
		case "full", "standard":
			refusal := ""
			if access == "full" {
				refusal = "Bad token scope"
			}
			expect(r.Path, path, "account", "")
			expect(r.Path, path, "privileged", refusal)
			expect(r.Path, path, "app", refusal)
		case "none":
		default:
			t.Errorf("%s is not in the table of what app passwords may do", method)
		}
	}

	for method, privileged := range map[string]bool{
		"chat.bsky.convo.listConvos": true, "CHAT.bsky.convo.listConvos": true, "chat.bsky.actor.deleteAccount": true,
		"com.atproto.server.createAccount": true,
		"chat.bskyish.x.y":                 false, "com.atproto.server.createAccountExtra": false, "com.atproto.moderation.createReport": false,
	} {
		refusal := ""
		if privileged {
			refusal = "Bad token method"
		}
		expect("/xrpc/*", "/xrpc/"+method, "account", "")
		expect("/xrpc/*", "/xrpc/"+method, "privileged", "")
		expect("/xrpc/*", "/xrpc/"+method, "app", refusal)
	}
}

// The limits hold on the server as it is, not just in the middlewares.
func TestAppPasswordLimits(t *testing.T) {
	s, acct := endpointTestServer(t)
	s.evtman = s.newTestEvtman(t)
	proxy := seedProxyTarget(t, s)
	main := mustCreateSession(t, s, acct.Did)
	app := logInSession(t, s, acct.Handle, addAppPassword(t, s, acct.Did, "app", false)).AccessToken
	privileged := logInSession(t, s, acct.Handle, addAppPassword(t, s, acct.Did, "privileged", true)).AccessToken

	get := func(target, token string, headers map[string]string) (int, map[string]any) {
		h := map[string]string{"Authorization": "Bearer " + token}
		for k, v := range headers {
			h[k] = v
		}
		w := serve(s, http.MethodGet, "/xrpc/"+target, "", h)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}

	// getSession shows the email: only OAuth grants hide it.
	if code, body := get("com.atproto.server.getSession", app, nil); code != 200 || body["email"] != acct.Email {
		t.Errorf("getSession: %d %v", code, body)
	}

	// It exports the account's repo like the account itself, deactivated or not.
	mustExec(t, s, "UPDATE repos SET deactivated = ? WHERE did = ?", true, acct.Did)
	if code, body := get("com.atproto.sync.listBlobs?did="+acct.Did, app, nil); code != 200 {
		t.Errorf("listBlobs of the deactivated account: %d %v", code, body)
	}
	mustExec(t, s, "UPDATE repos SET deactivated = ? WHERE did = ?", false, acct.Did)

	// The birth date is for the account's own session, to see and to change.
	const birthDate = `{"$type":"app.bsky.actor.defs#personalDetailsPref","birthDate":"2000-01-01T00:00:00.000Z"}`
	const tags = `{"$type":"app.bsky.actor.defs#interestsPref","tags":["birds"]}`
	if code, body := callJSON(s, "app.bsky.actor.putPreferences", main.AccessToken, `{"preferences":[`+birthDate+`]}`); code != 200 {
		t.Fatalf("putPreferences: %d %v", code, body)
	}
	if code, body := callJSON(s, "app.bsky.actor.putPreferences", app, `{"preferences":[`+birthDate+`]}`); code != 400 {
		t.Errorf("putPreferences with a birth date: %d %v", code, body)
	}
	if code, body := callJSON(s, "app.bsky.actor.putPreferences", app, `{"preferences":[`+tags+`]}`); code != 200 {
		t.Errorf("putPreferences without one: %d %v", code, body)
	}
	for what, token := range map[string]string{"app": app, "privileged": privileged, "account": main.AccessToken} {
		code, body := get("app.bsky.actor.getPreferences", token, nil)
		got := fmt.Sprint(body)
		if code != 200 || !strings.Contains(got, "birds") || strings.Contains(got, "2000-01-01") != (what == "account") {
			t.Errorf("getPreferences with the %s session: %d %s", what, code, got)
		}
	}

	code, body := callJSON(s, "com.atproto.server.createAppPassword", privileged, `{"name":"x"}`)
	expectError(t, "createAppPassword", code, body, 400, "InvalidToken", "Bad token scope")
	code, body = get("com.atproto.space.listSpaces", privileged, nil)
	expectError(t, "listSpaces", code, body, 400, "InvalidToken", "Bad token scope")
	code, body = get("com.atproto.space.getRepo?space=at:space/"+acct.Did+"/com.example.s/self&repo="+acct.Did, privileged, nil)
	expectError(t, "space.getRepo", code, body, 400, "InvalidToken", "Bad token scope")

	// The proxy target has no such service, so a request let through ends there.
	code, body = get("chat.bsky.convo.listConvos", app, proxy)
	expectError(t, "chat through the proxy", code, body, 400, "InvalidToken", "Bad token method")
	for what, token := range map[string]string{"privileged": privileged, "account": main.AccessToken} {
		if code, body := get("chat.bsky.convo.listConvos", token, proxy); body["error"] == "InvalidToken" || body["error"] == "insufficient_scope" {
			t.Errorf("chat with the %s session: %d %v", what, code, body)
		}
	}

	mint := func(token, lxm string) (int, map[string]any) {
		q := url.Values{"aud": {"did:web:elsewhere.test"}}
		if lxm != "" {
			q.Set("lxm", lxm)
		}
		return get("com.atproto.server.getServiceAuth?"+q.Encode(), token, nil)
	}
	for _, lxm := range []string{"chat.bsky.convo.getLog", "CHAT.BSKY.convo.getLog", "com.atproto.server.createAccount"} {
		code, body := mint(app, lxm)
		expectError(t, "a service token for "+lxm, code, body, 400, "InvalidRequest", "insufficient access to request a service auth token for the following method: "+lxm)
		for _, token := range []string{privileged, main.AccessToken} {
			if code, body := mint(token, lxm); code != 200 {
				t.Errorf("a service token for %s: %d %v", lxm, code, body)
			}
		}
	}
	for _, lxm := range []string{"app.bsky.feed.getTimeline", ""} {
		if code, body := mint(app, lxm); code != 200 {
			t.Errorf("a service token for %q: %d %v", lxm, code, body)
		}
	}
}

// OAuth clients have their own consent screen. They can't see or make app
// passwords.
func TestAppPasswordMethodsRefuseOAuth(t *testing.T) {
	for verb, methods := range map[string][]string{
		http.MethodGet:  {"com.atproto.server.listAppPasswords"},
		http.MethodPost: {"com.atproto.server.createAppPassword", "com.atproto.server.revokeAppPassword"},
	} {
		for _, method := range methods {
			s, acct := endpointTestServer(t)
			var r *http.Request
			if verb == http.MethodPost {
				r = httptest.NewRequest(verb, "/xrpc/"+method, strings.NewReader(`{"name":"x"}`))
				r.Header.Set("Content-Type", "application/json")
			} else {
				r = httptest.NewRequest(verb, "/xrpc/"+method, nil)
			}
			setProxyTestOAuth(t, s, r, acct.Did, "atproto transition:generic account:email?action=manage")
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, r)
			var body map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &body)
			expectError(t, method, w.Code, body, 403, "Forbidden", "OAuth credentials are not supported for this endpoint")
		}
	}
}
