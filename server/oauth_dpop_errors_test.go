package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
)

const dpopAlgsParam = `DPoP algs="RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES256K ES384 ES512"`

// PAR and the token endpoint refuse a bad DPoP proof with the reference's
// status, code, description and WWW-Authenticate header, and every answer
// carries a nonce and forbids caching, whether or not it is an error.
func TestOauthEndpointsDpopErrors(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	par, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
	token := url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {"ref-unknown"}}
	priv := newTestDpopKey(t)
	for _, ep := range []struct {
		path string
		form url.Values
	}{
		{path: "/oauth/par", form: par},
		{path: "/oauth/token", form: token},
	} {
		htu := "https://" + testHostname + ep.path
		other := newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/other", nil)
		noNonce := newEditedDpopProof(t, s, http.MethodPost, htu, nil, priv, func(_, claims map[string]any) { delete(claims, "nonce") })
		staleNonce := newEditedDpopProof(t, s, http.MethodPost, htu, nil, priv, func(_, claims map[string]any) { claims["nonce"] = "stale" })
		for _, tt := range []struct {
			name, proof      string
			code             int
			err, description string
			// header is the WWW-Authenticate header.
			header string
		}{
			{"not a JWT", "junk", 401, "invalid_dpop_proof", "Failed to verify DPoP proof: Invalid Compact JWS",
				dpopAlgsParam + `, error="invalid_dpop_proof", error_description="Failed to verify DPoP proof: Invalid Compact JWS"`},
			// A description holding a quote is left out of the header.
			{"another URL's proof", other, 401, "invalid_dpop_proof", `DPoP "htu" mismatch`,
				dpopAlgsParam + `, error="invalid_dpop_proof"`},
			{"no nonce", noNonce, 400, "use_dpop_nonce", "Authorization server requires nonce in DPoP proof", ""},
			{"stale nonce", staleNonce, 400, "use_dpop_nonce", `DPoP "nonce" mismatch`, ""},
		} {
			t.Run(ep.path+" "+tt.name, func(t *testing.T) {
				c, rec := newRequestContext(http.MethodPost, ep.path, ep.form.Encode(), map[string]string{
					"Content-Type": "application/x-www-form-urlencoded", "DPoP": tt.proof,
				})
				h := s.handleOauthPar
				if ep.path == "/oauth/token" {
					h = s.handleOauthToken
				}
				if err := h(c); err != nil {
					t.Fatal(err)
				}
				var body map[string]string
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if rec.Code != tt.code || body["error"] != tt.err || body["error_description"] != tt.description {
					t.Errorf("got %d %v", rec.Code, body)
				}
				if got := rec.Header().Get("WWW-Authenticate"); got != tt.header {
					t.Errorf("WWW-Authenticate = %s, want %s", got, tt.header)
				}
				exposed := rec.Header().Values("Access-Control-Expose-Headers")
				if slices.Contains(exposed, "WWW-Authenticate") != (tt.header != "") {
					t.Errorf("exposed headers: %v", exposed)
				}
				assertOauthResponseHeaders(t, s, rec)
			})
		}
	}

	t.Run("success", func(t *testing.T) {
		rec := pushPar(t, s, par, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil))
		if rec.Code != 201 {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		assertOauthResponseHeaders(t, s, rec)
	})
}

func assertOauthResponseHeaders(t *testing.T, s *Server, rec *httptest.ResponseRecorder) {
	t.Helper()
	h := rec.Header()
	if h.Get("Cache-Control") != "no-store" || h.Get("Pragma") != "no-cache" {
		t.Errorf("response may be cached: %v", h)
	}
	if h.Get("DPoP-Nonce") == "" || !slices.Contains(h.Values("Access-Control-Expose-Headers"), "DPoP-Nonce") {
		t.Errorf("no usable DPoP-Nonce: %v", h)
	}
}

func newTestDpopKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}
