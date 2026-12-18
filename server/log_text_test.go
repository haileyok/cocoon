package server

import (
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/logging"
	"github.com/haileyok/cocoon/oauth/provider"
)

// What clients and apps send is only logged up to a length: some of it needs no login.
func TestLongTextsInTheLog(t *testing.T) {
	long := strings.Repeat("a", 20_000)
	unknown := "https://a.example.com/" + long
	// A client on localhost has all of its metadata in its client_id.
	local := loopbackClient("atproto include:com.evilapp.auth?aud=did:web:a.example.com%23" + long)
	scope := "atproto include:com.evilapp.auth?aud=did:web:a.example.com%23" + long

	for name, tt := range map[string]struct {
		line string // what is logged, "" for nothing
		do   func(t *testing.T, s *Server, account *testAccount) int
		want int
	}{
		"par": {"error authenticating client", func(t *testing.T, s *Server, _ *testAccount) int {
			form, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
			form.Set("client_id", unknown)
			return pushPar(t, s, form, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)).Code
		}, 400},
		"par refused": {"par request refused", func(t *testing.T, s *Server, _ *testAccount) int {
			form, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
			form.Set("scope", "atproto "+long)
			return pushPar(t, s, form, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)).Code
		}, 400},
		"par, too many proofs": {"", func(t *testing.T, s *Server, _ *testAccount) int {
			attachOauthProviderWith(t, s, func(a *provider.Args) { a.DpopManagerArgs.ParProofLimits = limits(1, 1) })
			code := 0
			for range 3 {
				form, _ := url.ParseQuery(parForm("http://127.0.0.1/" + long))
				form.Set("client_id", "http://localhost?redirect_uri=http://127.0.0.1/"+long)
				code = pushPar(t, s, form, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)).Code
			}
			return code
		}, 201},
		"token": {"error authenticating client", func(t *testing.T, s *Server, _ *testAccount) int {
			return tokenRequest(t, s, url.Values{"grant_type": {"authorization_code"}, "client_id": {unknown}, "code": {"a"}, "redirect_uri": {"http://127.0.0.1/"}, "code_verifier": {strings.Repeat("a", 43)}}, "").Code
		}, 400},
		"revoke": {"could not authenticate client during revocation", func(t *testing.T, s *Server, _ *testAccount) int {
			return postRevoke(t, s, url.Values{"client_id": {unknown}, "token": {"a"}}, "").Code
		}, 200},
		"revoke another's": {"token not revoked", func(t *testing.T, s *Server, account *testAccount) int {
			first, _ := oauthTokenFlow(t, s, account, "http://localhost", "atproto")
			return postRevoke(t, s, url.Values{"client_id": {local}, "token": {first.RefreshToken}}, "").Code
		}, 200},
		"authorize": {"getting the client of an authorization request", func(t *testing.T, s *Server, account *testAccount) int {
			auth, _ := authorizationCodeFixture(t, s, account)
			auth.ClientId, auth.Sub, auth.Code, auth.Accepted = unknown, nil, nil, nil
			auth.CreatedAt = time.Now()
			if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
				t.Fatal(err)
			}
			q := url.Values{"client_id": {unknown}, "request_uri": {"urn:ietf:params:oauth:request_uri:" + auth.RequestId}}
			return serve(s, http.MethodGet, "/oauth/authorize?"+q.Encode(), "", nil).Code
		}, 400},
		"code": {"refusing to issue token: scope could not be resolved", func(t *testing.T, s *Server, account *testAccount) int {
			s.scopeResolver.(flakySets).mode.Store("set")
			auth, form := authorizationCodeFixture(t, s, account)
			auth.ClientId, auth.Parameters.Scope = local, scope
			form.Set("client_id", local)
			if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
				t.Fatal(err)
			}
			return tokenRequest(t, s, form, "").Code
		}, 400},
		"refresh": {"re-issuing previous scope", func(t *testing.T, s *Server, account *testAccount) int {
			_, refresh := oauthTokenFlow(t, s, account, local, scope)
			s.scopeResolver.(flakySets).mode.Store("set")
			refresh()
			return 200
		}, 200},
	} {
		t.Run(name, func(t *testing.T) {
			s, account := endpointTestServer(t)
			var log lockedBuffer
			s.logger = logging.New(&log, slog.LevelInfo)
			attachOauthProvider(t, s)
			s.scopeResolver = newFlakySets()
			s.loadTemplates()
			if code := tt.do(t, s, account); code != tt.want {
				t.Errorf("answered %d, want %d", code, tt.want)
			}
			found := false
			for line := range strings.Lines(log.String()) {
				found = found || tt.line != "" && strings.Contains(line, tt.line)
				if strings.Contains(line, "no room to remember") {
					continue // once in a while, for all
				}
				if tt.line == "" || len(line) > 5000 {
					t.Errorf("%d bytes are logged: %.300s", len(line), line)
				}
			}
			if !found && tt.line != "" {
				t.Errorf("%q isn't logged", tt.line)
			}
		})
	}
}

// An app's name in its attestation is as long as the app likes.
func TestLongAttestationsInTheLog(t *testing.T) {
	a := newAttestNet(t)
	var log lockedBuffer
	a.authority.s.logger = logging.New(&log, slog.LevelInfo)
	key, err := attestSignKey(t).PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	clientID, _ := attestRoutesApp(t, func(base string) map[string]any {
		return map[string]any{"/client-metadata.json": attestClientMetadata(base, map[string]any{"jwks": map[string]any{"keys": []any{key}}})}
	})
	clientID += "?" + strings.Repeat("a", 7000)
	r := a.attestExchange(t, a.attestSpace(t, clientID), a.app.attest(t, a.hostAud(), attestOpts{iss: clientID, signWith: attestSignKey(t)}))
	attestRejected(t, r, `Invalid client attestation for "http`)
	if n := len(log.String()); n == 0 || n > 3000 || !strings.Contains(log.String(), "client attestation refused") {
		t.Errorf("%d bytes are logged: %.300s", n, log.String())
	}
}
