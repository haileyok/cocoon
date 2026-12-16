package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// attachOauthProviderWith is attachOauthProvider with args adjusted by edit,
// typically to give replay caches small limits.
func attachOauthProviderWith(t *testing.T, s *Server, edit func(*provider.Args)) {
	t.Helper()
	args := provider.Args{
		Hostname:          testHostname,
		ClientManagerArgs: client.ManagerArgs{Cli: http.DefaultClient, Logger: s.logger},
		DpopManagerArgs: dpop.ManagerArgs{
			NonceSecret:           []byte("test-nonce-secret"),
			NonceRotationInterval: time.Hour,
			Logger:                s.logger,
			Hostname:              testHostname,
		},
	}
	edit(&args)
	s.oauthProvider = provider.NewProvider(args)
}

func limits(max, perNamespace int) dpop.ReplayLimits {
	return dpop.ReplayLimits{Max: max, MaxPerNamespace: perNamespace}
}

func decodeOauthError(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Error
}

func pushPar(t *testing.T, s *Server, form url.Values, proof string) *httptest.ResponseRecorder {
	t.Helper()
	c, rec := newRequestContext(http.MethodPost, "/oauth/par", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"DPoP":         proof,
	})
	if err := s.handleOauthPar(c); err != nil {
		c.Error(err)
	}
	return rec
}

func assertTemporarilyUnavailable(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusServiceUnavailable || decodeOauthError(t, rec) != "temporarily_unavailable" || rec.Header().Get("Retry-After") != "120" {
		t.Fatalf("want 503 temporarily_unavailable with Retry-After, got %d %q %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
}

// PAR still records proofs: the same proof cannot push twice.
func TestParRecordsDpopProof(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	form, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
	proof := newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)
	if rec := pushPar(t, s, form, proof); rec.Code != 201 {
		t.Fatalf("first push: %d %s", rec.Code, rec.Body.String())
	}
	if rec := pushPar(t, s, form, proof); rec.Code != 400 || decodeOauthError(t, rec) != "invalid_dpop_proof" {
		t.Fatalf("replayed proof: %d %s, want 400 invalid_dpop_proof", rec.Code, rec.Body.String())
	}
}

// A full DPoP or client assertion cache is a temporary server condition:
// 503 temporarily_unavailable with Retry-After, not a 400.
func TestParFullReplayCacheIs503(t *testing.T) {
	t.Run("dpop", func(t *testing.T) {
		s := newTestServer(t)
		attachOauthProviderWith(t, s, func(a *provider.Args) { a.DpopManagerArgs.ParProofLimits = limits(1, 1) })
		form, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
		for i, want := range []int{201, 503} {
			rec := pushPar(t, s, form, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil))
			if rec.Code != want {
				t.Fatalf("push %d: %d %s, want %d", i, rec.Code, rec.Body.String(), want)
			}
			if want == 503 {
				assertTemporarilyUnavailable(t, rec)
			}
		}
	})
	t.Run("client assertion", func(t *testing.T) {
		s := newTestServer(t)
		attachOauthProviderWith(t, s, func(a *provider.Args) { a.ParAssertionLimits = limits(1, 1) })
		c := newConfidentialClient(t)
		form, _ := url.ParseQuery(parForm("https://example.com/callback"))
		form.Set("client_id", c.id)
		form.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
		for i, want := range []int{201, 503} {
			form.Set("client_assertion", c.assertion(t, nil))
			rec := pushPar(t, s, form, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil))
			if rec.Code != want {
				t.Fatalf("push %d: %d %s, want %d", i, rec.Code, rec.Body.String(), want)
			}
			if want == 503 {
				assertTemporarilyUnavailable(t, rec)
			}
		}
	})
}

// seedResourceGrant stores an access token bound to priv's DPoP key.
func seedResourceGrant(t *testing.T, s *Server, did, access string, priv *ecdsa.PrivateKey) {
	t.Helper()
	key, err := jwk.FromRaw(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	jkt := base64.RawURLEncoding.EncodeToString(thumb)
	grant := provider.OauthToken{
		Token: access, Sub: did, ClientId: "http://localhost",
		RefreshToken: access + "-refresh", ExpiresAt: time.Now().Add(time.Hour),
		Parameters: provider.ParRequest{Scope: "atproto transition:generic", DpopJkt: &jkt},
	}
	if err := s.db.Create(context.Background(), &grant, nil).Error; err != nil {
		t.Fatal(err)
	}
}

const resourceTarget = "/xrpc/com.atproto.server.getSession"

func resourceRequest(s *Server, access, proof string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, resourceTarget, nil)
	r.Header.Set("Authorization", "DPoP "+access)
	r.Header.Set("DPoP", proof)
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w
}

// On resource requests the proof is recorded once the token is found and
// bound to the proof's key: a replay is refused, but a request without a
// valid token does not use up the proof.
func TestResourceProofRecordedAfterTokenCheck(t *testing.T) {
	s, account := endpointTestServer(t)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	access := "resource-replay-access"
	proof := newTestDpopProofWithKey(t, s, http.MethodGet, "https://"+testHostname+resourceTarget, &access, priv)

	// No token yet: refused, and the proof is not recorded.
	if w := resourceRequest(s, access, proof); w.Code != 401 || decodeOauthError(t, w) != "invalid_token" {
		t.Fatalf("unknown token: %d %s, want 401 invalid_token", w.Code, w.Body.String())
	}
	seedResourceGrant(t, s, account.Did, access, priv)
	if w := resourceRequest(s, access, proof); w.Code != 200 {
		t.Fatalf("first valid use: %d %s, want 200 (a refused request must not record the proof)", w.Code, w.Body.String())
	}
	if w := resourceRequest(s, access, proof); w.Code != 401 || decodeOauthError(t, w) != "invalid_dpop_proof" {
		t.Fatalf("replay: %d %s, want 401 invalid_dpop_proof", w.Code, w.Body.String())
	}
}

func TestResourceFullReplayCacheIs503(t *testing.T) {
	s, account := endpointTestServer(t)
	attachOauthProviderWith(t, s, func(a *provider.Args) { a.DpopManagerArgs.ResourceProofLimits = limits(1, 1) })
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	access := "resource-full-access"
	seedResourceGrant(t, s, account.Did, access, priv)
	for i, want := range []int{200, 503} {
		proof := newTestDpopProofWithKey(t, s, http.MethodGet, "https://"+testHostname+resourceTarget, &access, priv)
		w := resourceRequest(s, access, proof)
		if w.Code != want {
			t.Fatalf("request %d: %d %s, want %d", i, w.Code, w.Body.String(), want)
		}
		if want == 503 {
			assertTemporarilyUnavailable(t, w)
		}
	}
}

// The OAuth endpoints are limited per client IP; another address is not
// affected.
func TestOauthEndpointRateLimits(t *testing.T) {
	for endpoint, limit := range oauthEndpointLimits {
		t.Run(endpoint, func(t *testing.T) {
			s, _ := endpointTestServer(t)
			post := func(ip string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodPost, "/oauth/"+endpoint, strings.NewReader("client_id=http%3A%2F%2Flocalhost"))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.RemoteAddr = ip + ":1234"
				w := httptest.NewRecorder()
				s.echo.ServeHTTP(w, r)
				return w
			}
			for i := 0; i < limit; i++ {
				if w := post("198.51.100.1"); w.Code == http.StatusTooManyRequests {
					t.Fatalf("request %d of %d limited", i+1, limit)
				}
			}
			w := post("198.51.100.1")
			if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
				t.Fatalf("request over the limit: %d %q, want 429 with Retry-After", w.Code, w.Header().Get("Retry-After"))
			}
			if w := post("198.51.100.2"); w.Code == http.StatusTooManyRequests {
				t.Fatal("another address was limited")
			}
		})
	}
}

// One account can only fill its own share of the resource proof cache.
func TestResourceProofQuotaPerAccount(t *testing.T) {
	s, alice := endpointTestServer(t)
	attachOauthProviderWith(t, s, func(a *provider.Args) { a.DpopManagerArgs.ResourceProofLimits = limits(100, 1) })
	bob := s.createTestAccount(t, "bob.pds.test")
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seedResourceGrant(t, s, alice.Did, "alice-access", priv)
	seedResourceGrant(t, s, bob.Did, "bob-access", priv)
	request := func(access string) *httptest.ResponseRecorder {
		return resourceRequest(s, access, newTestDpopProofWithKey(t, s, http.MethodGet, "https://"+testHostname+resourceTarget, &access, priv))
	}
	if w := request("alice-access"); w.Code != 200 {
		t.Fatalf("alice first: %d %s", w.Code, w.Body.String())
	}
	w := request("alice-access")
	assertTemporarilyUnavailable(t, w)
	if w := request("bob-access"); w.Code != 200 {
		t.Fatalf("bob refused because alice used her share: %d %s", w.Code, w.Body.String())
	}
}

// The proof is recorded before the handler runs, so a concurrent replay of
// it cannot also be let through while the first request is in flight.
func TestResourceProofRecordedBeforeNext(t *testing.T) {
	s, account := endpointTestServer(t)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	access := "before-next-access"
	seedResourceGrant(t, s, account.Did, access, priv)
	proof := newTestDpopProofWithKey(t, s, http.MethodGet, "https://"+testHostname+resourceTarget, &access, priv)
	parsed, _, err := new(jwt.Parser).ParseUnverified(proof, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	jti, _ := parsed.Claims.(jwt.MapClaims)["jti"].(string)

	c, rec := newRequestContext(http.MethodGet, resourceTarget, "", map[string]string{
		"Authorization": "DPoP " + access,
		"DPoP":          proof,
	})
	called := false
	next := func(e echo.Context) error {
		called = true
		if err := s.oauthProvider.DpopManager.ConsumeResourceProof(&dpop.Proof{JTI: jti}, account.Did); !errors.Is(err, dpop.ErrProofReplayed) {
			t.Errorf("inside the handler the proof is not yet recorded: err = %v", err)
		}
		return e.NoContent(200)
	}
	if err := s.handleOauthSessionMiddleware(next)(c); err != nil {
		c.Error(err)
	}
	if !called {
		t.Fatalf("handler not reached: %d %s", rec.Code, rec.Body.String())
	}
}

func tokenRequest(t *testing.T, s *Server, form url.Values, dpopHeader string) *httptest.ResponseRecorder {
	t.Helper()
	r := authorizationCodeRequest(t, s, form)
	if dpopHeader != "" {
		r.Header.Set("DPoP", dpopHeader)
	}
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w
}

// A token request that fails before its grant is validated records nothing,
// so it cannot use up replay cache capacity.
func TestTokenFailedRequestDoesNotConsumeReplayCapacity(t *testing.T) {
	s, account := endpointTestServer(t)
	attachOauthProviderWith(t, s, func(a *provider.Args) { a.DpopManagerArgs.TokenProofLimits = limits(1, 1) })
	auth, form := authorizationCodeFixture(t, s, account)
	if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
		t.Fatal(err)
	}
	bad := []url.Values{
		{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {"nope"}},
		{"client_id": {"http://localhost"}, "grant_type": {"authorization_code"}, "code": {"nope"}, "redirect_uri": {"http://127.0.0.1/"}, "code_verifier": {form.Get("code_verifier")}},
	}
	for _, f := range bad {
		if w := tokenRequest(t, s, f, ""); w.Code != 400 {
			t.Fatalf("bad %s grant: %d %s, want 400", f.Get("grant_type"), w.Code, w.Body.String())
		}
	}
	if w := tokenRequest(t, s, form, ""); w.Code != 200 {
		t.Fatalf("valid exchange after failed requests: %d %s, want 200", w.Code, w.Body.String())
	}
}

// The token endpoint records proofs: one used for a code exchange cannot be
// used again for a refresh.
func TestTokenProofReplay(t *testing.T) {
	s, account := endpointTestServer(t)
	auth, form := authorizationCodeFixture(t, s, account)
	if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
		t.Fatal(err)
	}
	r := authorizationCodeRequest(t, s, form)
	proof := r.Header.Get("DPoP")
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	var resp OauthTokenResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil {
		t.Fatalf("exchange: %d %s", w.Code, w.Body.String())
	}
	refresh := url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {resp.RefreshToken}}
	if w := tokenRequest(t, s, refresh, proof); w.Code != 400 || decodeOauthError(t, w) != "invalid_dpop_proof" {
		t.Fatalf("refresh with a used proof: %d %s, want 400 invalid_dpop_proof", w.Code, w.Body.String())
	}
	// The replay is refused without revoking the session.
	if w := tokenRequest(t, s, refresh, ""); w.Code != 200 {
		t.Fatalf("refresh with a fresh proof: %d %s, want 200", w.Code, w.Body.String())
	}
}

func TestTokenFullReplayCacheIs503(t *testing.T) {
	s, account := endpointTestServer(t)
	attachOauthProviderWith(t, s, func(a *provider.Args) { a.DpopManagerArgs.TokenProofLimits = limits(1, 1) })
	auth, form := authorizationCodeFixture(t, s, account)
	if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
		t.Fatal(err)
	}
	w := tokenRequest(t, s, form, "")
	var resp OauthTokenResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil {
		t.Fatalf("exchange: %d %s", w.Code, w.Body.String())
	}
	refresh := url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {resp.RefreshToken}}
	assertTemporarilyUnavailable(t, tokenRequest(t, s, refresh, ""))
}

// Filling the PAR pools (DPoP proofs and client assertions) can only block
// new sign-ins: a confidential client's refresh still succeeds.
func TestParFloodDoesNotBlockRefresh(t *testing.T) {
	s, account := endpointTestServer(t)
	attachOauthProviderWith(t, s, func(a *provider.Args) {
		a.DpopManagerArgs.ParProofLimits = limits(2, 2)
		a.ParAssertionLimits = limits(1, 1)
	})
	flooder := newConfidentialClient(t)
	parFormFor := func() url.Values {
		f, _ := url.ParseQuery(parForm("https://example.com/callback"))
		f.Set("client_id", flooder.id)
		f.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
		f.Set("client_assertion", flooder.assertion(t, nil))
		return f
	}
	for i, want := range []int{201, 503, 503} {
		rec := pushPar(t, s, parFormFor(), newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil))
		if rec.Code != want {
			t.Fatalf("flood push %d: %d %s, want %d", i, rec.Code, rec.Body.String(), want)
		}
	}

	auth, _ := authorizationCodeFixture(t, s, account)
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"old-refresh"}}
	auth.ClientAuth = confidentialClientFixture(t, s, form, []string{"authorization_code", "refresh_token"})
	token := provider.OauthToken{
		ClientId: form.Get("client_id"), ClientAuth: auth.ClientAuth, Sub: account.Did,
		Parameters: auth.Parameters, Token: "old-access", RefreshToken: "old-refresh",
		ExpiresAt: time.Now().Add(-time.Hour),
	}
	if err := s.db.Create(t.Context(), &token, nil).Error; err != nil {
		t.Fatal(err)
	}
	if w := tokenRequest(t, s, form, ""); w.Code != 200 {
		t.Fatalf("refresh during a PAR flood: %d %s, want 200", w.Code, w.Body.String())
	}
}

// IPv6 clients are limited by /64, which one host or site usually holds.
func TestOauthRateLimitGroupsIPv6By64(t *testing.T) {
	s, _ := endpointTestServer(t)
	post := func(ip string) int {
		r := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader("client_id=http%3A%2F%2Flocalhost"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "[" + ip + "]:1234"
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w.Code
	}
	limit := oauthEndpointLimits["revoke"]
	for i := 0; i < limit; i++ {
		// A different address in the same /64 each time.
		if code := post(fmt.Sprintf("2001:db8:1:2::%x", i+1)); code == http.StatusTooManyRequests {
			t.Fatalf("request %d limited early", i)
		}
	}
	if code := post("2001:db8:1:2:ffff::1"); code != http.StatusTooManyRequests {
		t.Fatalf("another address in the same /64: %d, want 429", code)
	}
	if code := post("2001:db8:1:3::1"); code == http.StatusTooManyRequests {
		t.Fatal("a different /64 was limited")
	}
}

func TestClientAddressKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":            "192.0.2.7",
		"::ffff:192.0.2.7":     "192.0.2.7",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::1": "2001:db8:1:2::/64",
		"fe80::1%eth0":         "fe80::/64",
		"not an address":       "not an address",
	} {
		if got := clientAddressKey(in); got != want {
			t.Errorf("clientAddressKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// At its key cap the limiter refuses new keys (fail closed) but keeps
// serving keys it already tracks, until finished windows are swept.
func TestWindowLimiterKeyCapFailsClosed(t *testing.T) {
	var l windowLimiter
	now := time.Unix(1_700_000_000, 0)
	for _, k := range []string{"a", "b"} {
		if !l.takeCapped(k, time.Minute, 10, 2, now) {
			t.Fatalf("key %s refused below the cap", k)
		}
	}
	if l.takeCapped("c", time.Minute, 10, 2, now) {
		t.Fatal("a new key was admitted past the cap")
	}
	if !l.takeCapped("a", time.Minute, 10, 2, now) {
		t.Fatal("a tracked key was refused at the cap")
	}
	if !l.takeCapped("c", time.Minute, 10, 2, now.Add(time.Minute)) {
		t.Fatal("new key still refused after the sweep")
	}
}

// A pushed request refused by its checks (here an unregistered redirect_uri)
// records nothing, so it cannot use up the PAR pool.
func TestParFailedRequestDoesNotConsumeReplayCapacity(t *testing.T) {
	s := newTestServer(t)
	attachOauthProviderWith(t, s, func(a *provider.Args) { a.DpopManagerArgs.ParProofLimits = limits(1, 1) })
	bad, _ := url.ParseQuery(parForm("https://evil.example.com/cb"))
	if rec := pushPar(t, s, bad, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)); rec.Code != 400 {
		t.Fatalf("bad push: %d %s", rec.Code, rec.Body.String())
	}
	good, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
	if rec := pushPar(t, s, good, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)); rec.Code != 201 {
		t.Fatalf("valid push after a refused one: %d %s, want 201", rec.Code, rec.Body.String())
	}
}

// Revocation does not record proofs: they are optional there and a replay
// grants nothing, so revoke requests cannot fill the PAR or token pools.
func TestRevokeDoesNotRecordProofs(t *testing.T) {
	s, account := endpointTestServer(t)
	attachOauthProviderWith(t, s, func(a *provider.Args) {
		a.DpopManagerArgs.ParProofLimits = limits(1, 1)
		a.DpopManagerArgs.TokenProofLimits = limits(1, 1)
	})
	for i := 0; i < 3; i++ {
		c, rec := newRequestContext(http.MethodPost, "/oauth/revoke", revokeForm("http://localhost", "unknown"), map[string]string{
			"Content-Type": "application/x-www-form-urlencoded",
			"DPoP":         newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/revoke", nil),
		})
		if err := s.handleOauthRevoke(c); err != nil {
			c.Error(err)
		}
		if rec.Code != 200 {
			t.Fatalf("revoke: %d", rec.Code)
		}
	}
	good, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
	if rec := pushPar(t, s, good, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)); rec.Code != 201 {
		t.Fatalf("PAR after revokes: %d %s, want 201", rec.Code, rec.Body.String())
	}
	auth, form := authorizationCodeFixture(t, s, account)
	if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
		t.Fatal(err)
	}
	if w := tokenRequest(t, s, form, ""); w.Code != 200 {
		t.Fatalf("token after revokes: %d %s, want 200", w.Code, w.Body.String())
	}
}
