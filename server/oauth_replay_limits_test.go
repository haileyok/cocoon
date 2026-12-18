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
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/metrics"
	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// attachOauthProviderWith is attachOauthProvider with args adjusted by edit,
// typically to give replay caches small limits.
func attachOauthProviderWith(t *testing.T, s *Server, edit func(*provider.Args)) {
	t.Helper()
	args := provider.Args{
		Hostname:          testHostname,
		ClientManagerArgs: client.ManagerArgs{Cli: clientDocsHTTP, Logger: s.logger},
		DpopManagerArgs: dpop.ManagerArgs{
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
	if rec := pushPar(t, s, form, proof); rec.Code != 401 || decodeOauthError(t, rec) != "invalid_dpop_proof" {
		t.Fatalf("replayed proof: %d %s, want 401 invalid_dpop_proof", rec.Code, rec.Body.String())
	}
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
	if w := tokenRequest(t, s, refresh, proof); w.Code != 401 || decodeOauthError(t, w) != "invalid_dpop_proof" {
		t.Fatalf("refresh with a used proof: %d %s, want 401 invalid_dpop_proof", w.Code, w.Body.String())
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
	// The PAR pools fail open, so the flood itself succeeds; it fills them.
	for i, want := range []int{201, 201, 201} {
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

// The PAR pools fail open: when one is full a new, valid pushed request is
// still accepted (unrecorded, and counted), but a jti that was recorded is
// still refused.
func TestParFullReplayPoolFailsOpen(t *testing.T) {
	t.Run("dpop", func(t *testing.T) {
		s := newTestServer(t)
		attachOauthProviderWith(t, s, func(a *provider.Args) { a.DpopManagerArgs.ParProofLimits = limits(1, 1) })
		form, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
		first := newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)
		if rec := pushPar(t, s, form, first); rec.Code != 201 {
			t.Fatalf("first push: %d %s", rec.Code, rec.Body.String())
		}
		before := testutil.ToFloat64(metrics.OauthReplayUnrecorded.WithLabelValues("par_dpop"))
		if rec := pushPar(t, s, form, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)); rec.Code != 201 {
			t.Fatalf("push with the pool full: %d %s, want 201", rec.Code, rec.Body.String())
		}
		if got := testutil.ToFloat64(metrics.OauthReplayUnrecorded.WithLabelValues("par_dpop")) - before; got != 1 {
			t.Fatalf("unrecorded counter rose by %v, want 1", got)
		}
		if rec := pushPar(t, s, form, first); rec.Code != 401 || decodeOauthError(t, rec) != "invalid_dpop_proof" {
			t.Fatalf("replay of a recorded proof: %d %s, want 401 invalid_dpop_proof", rec.Code, rec.Body.String())
		}
	})
	t.Run("client assertion", func(t *testing.T) {
		s := newTestServer(t)
		attachOauthProviderWith(t, s, func(a *provider.Args) { a.ParAssertionLimits = limits(1, 1) })
		c := newConfidentialClient(t)
		form, _ := url.ParseQuery(parForm("https://example.com/callback"))
		form.Set("client_id", c.id)
		form.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
		first := c.assertion(t, nil)
		for i, assertion := range []string{first, c.assertion(t, nil)} {
			form.Set("client_assertion", assertion)
			if rec := pushPar(t, s, form, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)); rec.Code != 201 {
				t.Fatalf("push %d: %d %s, want 201", i, rec.Code, rec.Body.String())
			}
		}
		form.Set("client_assertion", first)
		if rec := pushPar(t, s, form, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)); rec.Code != 400 || decodeOauthError(t, rec) != "invalid_grant" {
			t.Fatalf("replay of a recorded assertion: %d %s, want 400 invalid_grant", rec.Code, rec.Body.String())
		}
	})
}

// A pushed request refused by its checks (here an unregistered redirect_uri)
// does not record its proof: the same proof then works for a valid request.
func TestParFailedRequestDoesNotRecordProof(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	proof := newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)
	bad, _ := url.ParseQuery(parForm("https://evil.example.com/cb"))
	if rec := pushPar(t, s, bad, proof); rec.Code != 400 {
		t.Fatalf("bad push: %d %s", rec.Code, rec.Body.String())
	}
	good, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
	if rec := pushPar(t, s, good, proof); rec.Code != 201 {
		t.Fatalf("valid push with the refused request's proof: %d %s, want 201", rec.Code, rec.Body.String())
	}
}

// Revocation does not record proofs: they are optional there and a replay
// grants nothing, so revoke requests cannot fill the token pool.
func TestRevokeDoesNotRecordProofs(t *testing.T) {
	s, account := endpointTestServer(t)
	attachOauthProviderWith(t, s, func(a *provider.Args) {
		a.DpopManagerArgs.TokenProofLimits = limits(1, 1)
		a.DpopManagerArgs.ParProofLimits = limits(1, 1)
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
	if n := s.oauthProvider.DpopManager.RecordedProofs(); n != 0 {
		t.Fatalf("revocation recorded %d proofs", n)
	}
	auth, form := authorizationCodeFixture(t, s, account)
	if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
		t.Fatal(err)
	}
	if w := tokenRequest(t, s, form, ""); w.Code != 200 {
		t.Fatalf("token after revokes: %d %s, want 200", w.Code, w.Body.String())
	}
}

// At its key cap the limiter evicts rather than refuses: a new address is
// admitted, and the least recently charged key is the one forgotten.
func TestWindowLimiterKeyCapEvicts(t *testing.T) {
	var l limitPool
	now := time.Unix(1_700_000_000, 0)
	const limit, cap = 2, 2
	rule := limitRule{limits: []rateLimit{{time.Minute, limit}}, maxKeys: cap}
	for _, k := range []string{"a", "b", "a"} {
		if !l.allow(rule, k, now) {
			t.Fatalf("key %s refused", k)
		}
	}
	if !l.allow(rule, "c", now) {
		t.Fatal("a full limiter refused a new address")
	}
	if l.len() != cap {
		t.Fatalf("limiter tracks %d keys, cap %d", l.len(), cap)
	}
	// "a" was charged after "b", so "b" went and "a" keeps its count.
	if l.allow(rule, "a", now) {
		t.Fatal("the most recently charged key was evicted instead of the least")
	}
}

// At its cap the limiter first drops the least recently charged keys whose
// window has finished, all of them, not just one, before it would evict a
// live key.
func TestWindowLimiterKeyCapDropsFinishedFirst(t *testing.T) {
	var l limitPool
	rule := limitRule{limits: []rateLimit{{time.Minute, 1}}, maxKeys: 3}
	t0 := time.Unix(1_700_000_000, 0)
	l.allow(rule, "old-1", t0)                    // windows end at t0+60s, t0+61s
	l.allow(rule, "old-2", t0.Add(time.Second))   //
	l.allow(rule, "live", t0.Add(30*time.Second)) // still live at t0+70s
	if !l.allow(rule, "new", t0.Add(70*time.Second)) {
		t.Fatal("new address refused")
	}
	if _, ok := l.keys.entries["old-2"]; ok || l.len() != 2 {
		t.Fatalf("finished keys not all dropped: %d keys tracked, want 2 (live, new)", l.len())
	}
	if l.allow(rule, "live", t0.Add(70*time.Second)) {
		t.Fatal("a live key was evicted while finished ones were available")
	}
}

// Password sign-in attempts from one IPv6 /64 share a limit.
func TestLoginLimiterGroupsIPv6By64(t *testing.T) {
	var l loginLimiter
	attempt := func(ip string) bool {
		r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.createSession", nil)
		r.RemoteAddr = "[" + ip + "]:1234"
		return l.allow(echo.New().NewContext(r, httptest.NewRecorder()), "alice.test", time.Now())
	}
	limit := loginLimits[0].limit
	for i := 0; i < limit; i++ {
		if !attempt(fmt.Sprintf("2001:db8:7:8::%x", i+1)) {
			t.Fatalf("attempt %d refused early", i)
		}
	}
	if attempt("2001:db8:7:8:ffff::1") {
		t.Fatal("another address in the same /64 was not limited")
	}
	if !attempt("2001:db8:7:9::1") {
		t.Fatal("a different /64 was limited")
	}
}

// Token proofs count against the account's share: one account at its quota
// is refused while another account's exchange works.
func TestTokenProofQuotaPerAccount(t *testing.T) {
	s, alice := endpointTestServer(t)
	attachOauthProviderWith(t, s, func(a *provider.Args) { a.DpopManagerArgs.TokenProofLimits = limits(100, 1) })
	bob := s.createTestAccount(t, "bob.pds.test")
	exchange := func(account *testAccount, n int) *httptest.ResponseRecorder {
		auth, form := authorizationCodeFixture(t, s, account)
		auth.RequestId = fmt.Sprintf("quota-request-%d", n)
		auth.Code = to.StringPtr(fmt.Sprintf("quota-code-%d", n))
		form.Set("code", *auth.Code)
		verifier, challenge := testPKCE(*auth.Code)
		auth.Parameters.CodeChallenge = challenge
		form.Set("code_verifier", verifier)
		if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
			t.Fatal(err)
		}
		return tokenRequest(t, s, form, "")
	}
	if w := exchange(alice, 1); w.Code != 200 {
		t.Fatalf("alice first: %d %s", w.Code, w.Body.String())
	}
	assertTemporarilyUnavailable(t, exchange(alice, 2))
	if w := exchange(bob, 3); w.Code != 200 {
		t.Fatalf("bob refused because alice used her share: %d %s", w.Code, w.Body.String())
	}
}

// A refresh that fails its checks (wrong DPoP key, wrong client) records
// nothing, so it cannot use up the token pool before a valid refresh.
func TestTokenRefreshFailuresDoNotConsumeReplayCapacity(t *testing.T) {
	for _, failure := range []string{"wrong dpop key", "wrong client"} {
		t.Run(failure, func(t *testing.T) {
			s, account := endpointTestServer(t)
			attachOauthProviderWith(t, s, func(a *provider.Args) { a.DpopManagerArgs.TokenProofLimits = limits(1, 1) })
			auth, _ := authorizationCodeFixture(t, s, account)
			for _, n := range []string{"1", "2"} {
				tok := provider.OauthToken{
					ClientId: "http://localhost", ClientAuth: provider.ClientAuth{Method: "none"}, Sub: account.Did,
					Parameters: auth.Parameters, Token: "access-" + n, RefreshToken: "refresh-" + n,
					ExpiresAt: time.Now().Add(-time.Hour),
				}
				if err := s.db.Create(t.Context(), &tok, nil).Error; err != nil {
					t.Fatal(err)
				}
			}
			bad := url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {"refresh-1"}}
			dpopHeader := ""
			switch failure {
			case "wrong dpop key":
				dpopHeader = newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/token", nil)
			case "wrong client":
				bad.Set("client_id", "http://localhost/")
			}
			if w := tokenRequest(t, s, bad, dpopHeader); w.Code != 400 || decodeOauthError(t, w) != "invalid_grant" {
				t.Fatalf("failing refresh: %d %s, want 400 invalid_grant", w.Code, w.Body.String())
			}
			good := url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {"refresh-2"}}
			if w := tokenRequest(t, s, good, ""); w.Code != 200 {
				t.Fatalf("valid refresh after a failed one: %d %s, want 200", w.Code, w.Body.String())
			}
		})
	}
}

// A restart makes new nonces, as the proofs that were used are forgotten: a used one is
// refused, and the client goes on with the nonce it is told.
func TestProofUsedBeforeARestart(t *testing.T) {
	s, account := endpointTestServer(t)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	access := "restart-access"
	seedResourceGrant(t, s, account.Did, access, priv)
	proof := newTestDpopProofWithKey(t, s, http.MethodGet, "https://"+testHostname+resourceTarget, &access, priv)
	if w := resourceRequest(s, access, proof); w.Code != 200 {
		t.Fatalf("before the restart: %d %s", w.Code, w.Body.String())
	}

	attachOauthProvider(t, s)
	w := resourceRequest(s, access, proof)
	if w.Code != 401 || decodeOauthError(t, w) != "use_dpop_nonce" || !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="use_dpop_nonce"`) {
		t.Fatalf("a used proof after the restart: %d %s, want 401 use_dpop_nonce", w.Code, w.Body.String())
	}
	if got, want := w.Header().Get("DPoP-Nonce"), s.oauthProvider.NextNonce(); got != want {
		t.Fatalf("DPoP-Nonce %q, want %q", got, want)
	}
	again := newTestDpopProofWithKey(t, s, http.MethodGet, "https://"+testHostname+resourceTarget, &access, priv)
	if w := resourceRequest(s, access, again); w.Code != 200 {
		t.Fatalf("with the new nonce: %d %s", w.Code, w.Body.String())
	}
}

// PAR needs no login, and a client_id can be long: only its count is kept.
func TestParKeepsLittlePerProof(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	heap := func() int {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int(m.HeapAlloc)
	}
	const n = 200
	for i := range n {
		form, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
		uri := fmt.Sprintf("http://127.0.0.1/%d/%s", i, strings.Repeat("a", 40<<10))
		form.Set("redirect_uri", uri)
		form.Set("client_id", "http://localhost?scope=atproto&redirect_uri="+url.QueryEscape(uri))
		if rec := pushPar(t, s, form, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)); rec.Code != 201 {
			t.Fatalf("%d %.300s", rec.Code, rec.Body)
		}
	}
	if held := s.oauthProvider.DpopManager.RecordedProofs(); held != n {
		t.Fatalf("%d proofs remembered, want %d", held, n)
	}
	with := heap()
	attachOauthProvider(t, s) // a new, empty store
	// The counts take 256 KB, once per minute.
	if kept := with - heap(); kept > 512<<10 {
		t.Errorf("%d proofs keep %d bytes", n, kept)
	}
	runtime.KeepAlive(s)
}

// One client may refresh 1,000 tokens a second for its users. It can't use up the room
// of the others by that, nor can ten.
func TestTokenAssertionsPerClient(t *testing.T) {
	const longest = 120 // seconds that an assertion is remembered at most
	p := provider.NewProvider(provider.Args{DpopManagerArgs: dpop.ManagerArgs{Logger: slog.New(slog.DiscardHandler)}})
	take := func(client string, most int) (n int) {
		for ; n < most; n++ {
			if err := p.ConsumeTokenAssertion(client, &provider.ClientAuth{Method: "private_key_jwt", Jti: fmt.Sprint(n)}); err != nil {
				if !errors.Is(err, dpop.ErrReplayCacheFull) {
					t.Fatal(err)
				}
				break
			}
		}
		return n
	}
	if n := take("https://large.example/client.json", 1<<30); n < 1000*longest {
		t.Fatalf("a client that is alone has room for %d refreshes, want %d", n, 1000*longest)
	}
	for i := range 9 {
		take(fmt.Sprint("https://greedy.example/", i), 1<<30)
	}
	if n := take("https://small.example/client.json", 1000); n != 1000 {
		t.Fatalf("beside ten greedy clients another one has room for %d refreshes, want 1000", n)
	}
}

func TestProofMemory(t *testing.T) {
	for _, tt := range []struct {
		room int64
		err  error
		want int
	}{
		{0, errors.ErrUnsupported, 32 << 20},
		{0, nil, 16 << 20},
		{512 << 20, nil, 32 << 20},
		{1 << 30, nil, 64 << 20},
		{4 << 30, nil, 96 << 20},
		{math.MaxInt64, nil, 96 << 20},
	} {
		if got := proofMemory(tt.room, tt.err); got != tt.want {
			t.Errorf("room %d, %v: %d bytes, want %d", tt.room, tt.err, got, tt.want)
		}
	}
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(512 << 20))
	if got := proofMemory(4<<30, nil); got != 32<<20 {
		t.Errorf("GOMEMLIMIT=512MiB: %d bytes, want %d", got, 32<<20)
	}
}

// slowContext takes its time when somebody first asks whether it is done.
type slowContext struct {
	context.Context
	once *sync.Once
	wait time.Duration
}

func (c slowContext) Done() <-chan struct{} {
	c.once.Do(func() { time.Sleep(c.wait) })
	return c.Context.Done()
}

// A proof whose nonce ends while the token is looked up is refused as one that comes
// later: the client is told the next nonce, not that it repeats itself.
func TestNonceEndsWhileTheTokenIsLookedUp(t *testing.T) {
	s, account := endpointTestServer(t)
	attachOauthProviderWith(t, s, func(a *provider.Args) { a.DpopManagerArgs.NonceRotationInterval = 100 * time.Millisecond })
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	access := "slow-access"
	seedResourceGrant(t, s, account.Did, access, priv)
	proof := newTestDpopProofWithKey(t, s, http.MethodGet, "https://"+testHostname+resourceTarget, &access, priv)
	r := httptest.NewRequest(http.MethodGet, resourceTarget, nil)
	r = r.WithContext(slowContext{r.Context(), new(sync.Once), 350 * time.Millisecond})
	r.Header.Set("Authorization", "DPoP "+access)
	r.Header.Set("DPoP", proof)
	w := httptest.NewRecorder()
	c := s.echo.NewContext(r, w)
	if err := s.handleOauthSessionMiddleware(func(e echo.Context) error { return e.NoContent(200) })(c); err != nil {
		c.Error(err)
	}
	if w.Code != 401 || decodeOauthError(t, w) != "use_dpop_nonce" {
		t.Fatalf("%d %s, want 401 use_dpop_nonce", w.Code, w.Body.String())
	}

	// And at the OAuth endpoints.
	w = httptest.NewRecorder()
	if err := replayRecordError(s.echo.NewContext(httptest.NewRequest(http.MethodPost, "/oauth/token", nil), w), s.oauthProvider.DpopManager.ConsumeTokenProof(endedProof(t, s, access, priv), account.Did)); err != nil {
		t.Fatal(err)
	}
	if w.Code != 400 && w.Code != 401 || decodeOauthError(t, w) != "use_dpop_nonce" {
		t.Fatalf("token endpoint: %d %s, want use_dpop_nonce", w.Code, w.Body.String())
	}
}

// endedProof returns a checked proof whose nonce has ended since.
func endedProof(t *testing.T, s *Server, access string, priv *ecdsa.PrivateKey) *dpop.Proof {
	t.Helper()
	h := http.Header{"Dpop": {newTestDpopProofWithKey(t, s, http.MethodGet, "https://"+testHostname+resourceTarget, &access, priv)}}
	proof, err := s.oauthProvider.DpopManager.CheckProof(http.MethodGet, resourceTarget, h, &access)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(350 * time.Millisecond)
	return proof
}
