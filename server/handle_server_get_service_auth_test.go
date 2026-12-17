package server

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

func TestGetServiceAuthPermissions(t *testing.T) {
	const method = "app.bsky.feed.getTimeline"
	for _, tc := range []struct {
		name, scope, aud, lxm string
		legacy                bool
		want                  int
	}{
		{"atproto only", "atproto", testDid, "com.atproto.repo.createRecord", false, 403},
		{"matching RPC", "atproto rpc:" + method + "?aud=did:web:appview.test", "did:web:appview.test", method, false, 200},
		{"wrong audience", "rpc:" + method + "?aud=did:web:other.test", "did:web:appview.test", method, false, 403},
		{"wrong method", "rpc:app.bsky.feed.getFeed?aud=did:web:appview.test", "did:web:appview.test", method, false, 403},
		{"methodless requires wildcard", "rpc:" + method + "?aud=did:web:appview.test", "did:web:appview.test", "", false, 403},
		{"wildcard method", "rpc:*?aud=did:web:appview.test", "did:web:appview.test", "", false, 200},
		{"wildcard audience", "rpc:" + method + "?aud=*", "did:web:appview.test", method, false, 200},
		{"generic", "atproto transition:generic", "did:web:appview.test", method, false, 200},
		{"generic excludes chat", "transition:generic", "did:web:chat.test", "chat.bsky.convo.getConvo", false, 403},
		{"generic excludes chat in any case", "transition:generic", "did:web:chat.test", "Chat.Bsky.convo.getConvo", false, 403},
		{"chat", "transition:chat.bsky", "did:web:chat.test", "chat.bsky.convo.getConvo", false, 200},
		{"chat excludes other RPCs", "transition:chat.bsky", "did:web:appview.test", method, false, 403},
		{"email grants no RPC", "transition:email", "did:web:appview.test", method, false, 403},
		{"legacy unchanged", "", "did:web:appview.test", method, true, 200},
		{"service ref exact grant", "rpc:town.delve.actor.getPreferences?aud=did:web:api.delve.town%23bsky_appview", "did:web:api.delve.town#bsky_appview", "town.delve.actor.getPreferences", false, 200},
		{"membership exact grant", "rpc:town.delve.membership.getMembership?aud=did:web:api.delve.town%23bsky_appview", "did:web:api.delve.town#bsky_appview", "town.delve.membership.getMembership", false, 200},
		{"different service grant", "rpc:" + method + "?aud=did:web:appview.test%23other", "did:web:appview.test#view", method, false, 403},
		{"bare grant cannot authorize service ref", "rpc:" + method + "?aud=did:web:appview.test", "did:web:appview.test#view", method, false, 403},
		{"service grant cannot authorize bare DID", "rpc:" + method + "?aud=did:web:appview.test%23view", "did:web:appview.test", method, false, 403},
		{"malformed DID", "transition:generic", "did:WEB:appview.test#view", method, false, 400},
		{"DID of another method", "transition:generic", "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme", method, false, 400},
		{"empty fragment", "transition:generic", "did:web:appview.test#", method, false, 400},
		{"multiple fragments", "transition:generic", "did:web:appview.test#view#other", method, false, 400},
		{"path before fragment", "transition:generic", "did:web:appview.test/path#view", method, false, 400},
		{"query before fragment", "transition:generic", "did:web:appview.test?x=y#view", method, false, 400},
		{"invalid fragment escape", "transition:generic", "did:web:appview.test#bad%GG", method, false, 400},
		{"fragment whitespace", "transition:generic", "did:web:appview.test#bad name", method, false, 400},
		{"fragment unicode", "transition:generic", "did:web:appview.test#café", method, false, 400},
		{"fragment escaped bytes and RFC punctuation", "transition:generic", "did:web:appview.test#svc%20name/path?x=y:@!$&'()*+,;~", method, false, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			attachOauthProvider(t, s)
			account := s.createTestAccount(t, "service.pds.test")
			repo, err := s.getRepoActorByDid(context.Background(), account.Did)
			if err != nil {
				t.Fatal(err)
			}
			s.echo = echo.New()
			s.echo.Validator = newTestValidator()
			s.addRoutes()
			target := "/xrpc/com.atproto.server.getServiceAuth?" + url.Values{"aud": {tc.aud}, "lxm": {tc.lxm}, "exp": {fmt.Sprint(time.Now().Unix() + 60)}}.Encode()
			r := httptest.NewRequest(http.MethodGet, target, nil)
			if tc.legacy {
				session, err := s.createSession(context.Background(), &repo.Repo)
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("Authorization", "Bearer "+session.AccessToken)
			} else {
				// Seed an OAuth resource grant with a real, matching DPoP proof.
				access := "service-auth-test-access"
				proof := newTestDpopProof(t, s, http.MethodGet, "https://"+testHostname+target, &access)
				parsed, _, err := new(jwt.Parser).ParseUnverified(proof, jwt.MapClaims{})
				if err != nil {
					t.Fatal(err)
				}
				keyJSON, err := json.Marshal(parsed.Header["jwk"])
				if err != nil {
					t.Fatal(err)
				}
				key, err := jwk.ParseKey(keyJSON)
				if err != nil {
					t.Fatal(err)
				}
				thumb, err := key.Thumbprint(crypto.SHA256)
				if err != nil {
					t.Fatal(err)
				}
				jkt := base64.RawURLEncoding.EncodeToString(thumb)
				grant := provider.OauthToken{
					Token: access, Sub: account.Did, ClientId: "http://localhost",
					RefreshToken: "service-auth-test-refresh", ExpiresAt: time.Now().Add(time.Hour),
					Parameters: provider.ParRequest{Scope: tc.scope, DpopJkt: &jkt},
				}
				if err := s.db.Create(context.Background(), &grant, nil).Error; err != nil {
					t.Fatal(err)
				}
				r.Header.Set("Authorization", "DPoP "+access)
				r.Header.Set("DPoP", proof)
			}
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d", w.Code, tc.want)
			}
			var response map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if tc.want == 400 {
				if w.Body.String() != `{"error":"InvalidRequest","message":"aud must be a valid atproto DID or did#serviceId reference"}` {
					t.Fatalf("unexpected validation response: %q", w.Body.String())
				}
				return
			}
			if tc.want == 403 {
				if response["error"] != "ScopeMissingError" || response["token"] != "" {
					t.Fatal("expected ScopeMissingError without a service token")
				}
				lxm := tc.lxm
				if lxm == "" {
					lxm = "*"
				}
				// The aud as oauth-scopes writes it: only "#" is escaped.
				want := `Missing required scope "rpc:` + lxm + "?aud=" + strings.ReplaceAll(tc.aud, "#", "%23") + `"`
				if response["message"] != want {
					t.Fatalf("message %s, want %s", response["message"], want)
				}
				return
			}
			token, _, err := new(jwt.Parser).ParseUnverified(response["token"], jwt.MapClaims{})
			if err != nil {
				t.Fatal(err)
			}
			claims := token.Claims.(jwt.MapClaims)
			if claims["iss"] != account.Did || claims["aud"] != tc.aud {
				t.Fatal("service token changed subject or audience")
			}
			if tc.lxm == "" {
				if _, ok := claims["lxm"]; ok {
					t.Fatal("methodless token unexpectedly contains lxm")
				}
			} else if claims["lxm"] != tc.lxm {
				t.Fatal("service token changed method")
			}
		})
	}
}

// TestServiceAuthAudience holds verdicts of the reference's isAtprotoDid and
// isAtprotoDidRefAbsolute.
func TestServiceAuthAudience(t *testing.T) {
	for aud, want := range map[string]bool{
		"did:plc:ewvi7nxzyoun6zhxrhs64oiz":         true,
		"did:plc:ewvi7nxzyoun6zhxrhs64oiz#a":       true,
		"did:plc:ewvi7nxzyoun6zhxrhs64oi":          false,
		"did:plc:ewvi7nxzyoun6zhxrhs64oi1":         false,
		"did:plc:Ewvi7nxzyoun6zhxrhs64oiz":         false,
		"did:web:example.com":                      true,
		"did:web:example.com:path":                 false,
		"did:web:example.com%3A8080":               false,
		"did:web:localhost":                        true,
		"did:web:localhost%3A8080":                 true,
		"did:web:localhost%3A8080:path":            false,
		"did:web:localhost%3Aabc":                  false,
		"did:web:localhost%3A99999":                false,
		"did:web:localhost:8080":                   false,
		"did:web::example.com":                     false,
		"did:web:exa%20mple.com":                   false,
		"did:web:":                                 false,
		"did:example:a":                            false,
		"example.com":                              false,
		"did:web:example.com#a%2":                  false,
		"did:web:example.com#atproto_pds?x=/y%2Fz": true,
	} {
		if got := validServiceAuthAudience(aud); got != want {
			t.Errorf("%s: %v, want %v", aud, got, want)
		}
	}
}

// TestServiceAuthRefusals checks what getServiceAuth says when it makes no
// token. The last two are cocoon's own.
func TestServiceAuthRefusals(t *testing.T) {
	s := newRoutedTestServer(t)
	account := s.createTestAccount(t, "alice.test")
	repo, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	const timeline = "app.bsky.feed.getTimeline"
	ok := authAnswer{status: 200}
	tooFar := authAnswer{400, "BadExpiration", "cannot request a token with an expiration more than an hour in the future"}
	for _, tc := range []struct {
		name, aud, lxm, exp string
		in                  time.Duration // sets exp
		want                authAnswer
	}{
		{name: "no exp", lxm: timeline, want: ok},
		{name: "no exp or method", want: ok},
		{name: "exp 0", exp: "0", want: ok},
		{name: "past", exp: "1", lxm: timeline, want: authAnswer{400, "BadExpiration", "expiration is in past"}},
		{name: "negative", exp: "-1", lxm: timeline, want: authAnswer{400, "BadExpiration", "expiration is in past"}},
		{name: "in milliseconds", exp: "1800000000000", lxm: timeline, want: tooFar},
		{name: "within the hour", in: 59 * time.Minute, lxm: timeline, want: ok},
		{name: "after it", in: 61 * time.Minute, lxm: timeline, want: tooFar},
		{name: "after it, without a method", in: 61 * time.Minute, want: tooFar},
		{name: "within the minute, without a method", in: 50 * time.Second, want: ok},
		{name: "after it, without a method", in: 70 * time.Second, want: authAnswer{400, "BadExpiration", "cannot request a method-less token with an expiration more than a minute in the future"}},
		{name: "not a number", exp: "soon", want: authAnswer{400, "InvalidRequest", `Invalid com.atproto.server.getServiceAuth params: Expected integer value type (got "soon")`}},
		{name: "a fraction", exp: "1800000000.5", want: authAnswer{400, "InvalidRequest", `Invalid com.atproto.server.getServiceAuth params: Expected integer value type (got "1800000000.5")`}},
		{name: "a whole number with a point", exp: "1800000000.0", want: authAnswer{400, "InvalidRequest", `Invalid com.atproto.server.getServiceAuth params: Expected integer value type (got "1800000000.0")`}},
		{name: "not a method", lxm: "timeline", want: authAnswer{400, "InvalidRequest", `Invalid com.atproto.server.getServiceAuth params: Invalid NSID (got "timeline")`}},
		{name: "protected", lxm: "com.atproto.server.updateEmail", want: authAnswer{400, "InvalidRequest", "cannot request a service auth token for the following protected method: com.atproto.server.updateEmail"}},
		{name: "protected, and too late", exp: "1", lxm: "com.atproto.server.updateEmail", want: authAnswer{400, "BadExpiration", "expiration is in past"}},
		{name: "for itself", lxm: "com.atproto.server.GetServiceAuth", want: authAnswer{400, "InvalidRequest", "may not generate auth tokens recursively"}},
		{name: "for an account here", aud: s.config.Did + "#atproto_pds", lxm: "com.atproto.server.createAccount", want: authAnswer{400, "InvalidRequest", "may not generate createAccount tokens for this server"}},
	} {
		q := url.Values{"aud": {"did:web:other.test"}}
		if tc.aud != "" {
			q.Set("aud", tc.aud)
		}
		if tc.lxm != "" {
			q.Set("lxm", tc.lxm)
		}
		if tc.in != 0 {
			tc.exp = fmt.Sprint(time.Now().Add(tc.in).Unix())
		}
		if tc.exp != "" {
			q.Set("exp", tc.exp)
		}
		if got, _ := askWith(t, s, "GET", "/xrpc/com.atproto.server.getServiceAuth?"+q.Encode(), "Bearer "+session.AccessToken); got != tc.want {
			t.Errorf("%s:\n got %v\nwant %v", tc.name, got, tc.want)
		}
	}
}

// The tokens this server signs as an account have the header the reference's
// have, and the claims that were asked for.
func TestServiceTokenContents(t *testing.T) {
	s := newRoutedTestServer(t)
	account := s.createTestAccount(t, "alice.test")
	repo, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	const aud, lxm = "did:web:other.test", "app.bsky.feed.getTimeline"
	ask := func(query string) string {
		r := httptest.NewRequest("GET", "/xrpc/com.atproto.server.getServiceAuth?aud="+aud+query, nil)
		r.Header.Set("Authorization", "Bearer "+session.AccessToken)
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		var res struct{ Token string }
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || res.Token == "" {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body)
		}
		return res.Token
	}
	proxied, err := mintServiceToken(repo, aud, lxm)
	if err != nil {
		t.Fatal(err)
	}
	soon := float64(time.Now().Unix() + 30)
	for _, tc := range []struct {
		name, token string
		lxm         any
		exp         float64 // 0 is a minute after iat, -1 is 0
	}{
		{"for the proxy", proxied, lxm, 0},
		{"asked for", ask("&lxm=" + lxm), lxm, 0},
		{"for any method", ask(""), nil, 0},
		{"with an expiry", ask(fmt.Sprintf("&exp=%.0f", soon)), nil, soon},
		{"with none", ask("&exp=0"), nil, -1},
	} {
		header, claims, ok := decodeToken(tc.token)
		if !ok {
			t.Fatalf("%s: %s", tc.name, tc.token)
		}
		if len(header) != 2 || header["typ"] != "JWT" || header["alg"] != "ES256K" {
			t.Errorf("%s: header %v", tc.name, header)
		}
		exp := tc.exp
		switch exp {
		case 0:
			exp = claims["iat"].(float64) + 60
		case -1:
			exp = 0
		}
		if claims["iss"] != account.Did || claims["aud"] != aud || claims["lxm"] != tc.lxm || claims["exp"] != exp {
			t.Errorf("%s: claims %v, want lxm %v and exp %v", tc.name, claims, tc.lxm, exp)
		}
	}
}
