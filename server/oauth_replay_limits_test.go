package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// attachOauthProviderWithCaps is attachOauthProvider with small replay caches.
func attachOauthProviderWithCaps(t *testing.T, s *Server, dpopCap, assertionCap int) {
	t.Helper()
	s.oauthProvider = provider.NewProvider(provider.Args{
		Hostname:                 testHostname,
		ClientManagerArgs:        client.ManagerArgs{Cli: http.DefaultClient, Logger: s.logger},
		ClientAssertionCacheSize: assertionCap,
		DpopManagerArgs: dpop.ManagerArgs{
			NonceSecret:           []byte("test-nonce-secret"),
			NonceRotationInterval: time.Hour,
			Logger:                s.logger,
			Hostname:              testHostname,
			JTICacheSize:          dpopCap,
		},
	})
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
	if rec.Code != http.StatusServiceUnavailable || decodeOauthError(t, rec) != "temporarily_unavailable" || rec.Header().Get("Retry-After") == "" {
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
		attachOauthProviderWithCaps(t, s, 1, 0)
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
		attachOauthProviderWithCaps(t, s, 0, 1)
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
	attachOauthProviderWithCaps(t, s, 1, 0)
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
