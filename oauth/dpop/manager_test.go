package dpop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/google/uuid"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/oautherr"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// TestCheckProofClockSkew checks how far a client's clock may be off: the
// reference accepts a proof whose iat is up to 190 seconds old or 180 seconds
// ahead (maxTokenAge 10, clockTolerance 180), and gives exp and nbf the same
// 180 seconds.
func TestCheckProofClockSkew(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	pub, err := jwk.FromRaw(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	pubJSON, err := json.Marshal(pub)
	if err != nil {
		t.Fatal(err)
	}
	var pubMap map[string]any
	if err := json.Unmarshal(pubJSON, &pubMap); err != nil {
		t.Fatal(err)
	}

	dm := NewManager(ManagerArgs{
		NonceSecret: make([]byte, 32),
		Hostname:    "pds.example.com",
	})

	sign := func(t *testing.T, iat time.Time, extra jwt.MapClaims) string {
		t.Helper()
		claims := jwt.MapClaims{
			"jti":   uuid.NewString(),
			"htm":   http.MethodPost,
			"htu":   "https://pds.example.com/oauth/par",
			"iat":   iat.Unix(),
			"nonce": dm.NextNonce(),
		}
		for k, v := range extra {
			claims[k] = v
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		tok.Header["typ"] = "dpop+jwt"
		tok.Header["jwk"] = pubMap
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	now := time.Unix(time.Now().Unix(), 0)
	dm.now = func() time.Time { return now }
	at := func(seconds int) time.Time { return now.Add(time.Duration(seconds) * time.Second) }
	tests := []struct {
		name      string
		iat       time.Time
		extra     jwt.MapClaims
		wantError bool
	}{
		{name: "client clock 4s ahead", iat: at(4)},
		{name: "client clock 150s ahead", iat: at(150)},
		{name: "client clock 180s ahead", iat: at(180)},
		{name: "client clock 181s ahead", iat: at(181), wantError: true},
		{name: "190s old", iat: at(-190)},
		{name: "191s old", iat: at(-191), wantError: true},
		{name: "exp 179s ago", iat: now, extra: jwt.MapClaims{"exp": at(-179).Unix()}},
		{name: "exp 180s ago", iat: now, extra: jwt.MapClaims{"exp": at(-180).Unix()}, wantError: true},
		{name: "nbf in 180s", iat: now, extra: jwt.MapClaims{"nbf": at(180).Unix()}},
		{name: "nbf in 181s", iat: now, extra: jwt.MapClaims{"nbf": at(181).Unix()}, wantError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			h.Set("DPoP", sign(t, tt.iat, tt.extra))

			_, err := dm.CheckProof(http.MethodPost, "/oauth/par", h, nil)
			if tt.wantError && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tt.wantError && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

type testProofSigner struct {
	priv   *ecdsa.PrivateKey
	pubMap map[string]any
}

func newTestProofSigner(t *testing.T) *testProofSigner {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.FromRaw(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	pubJSON, err := json.Marshal(pub)
	if err != nil {
		t.Fatal(err)
	}
	var pubMap map[string]any
	if err := json.Unmarshal(pubJSON, &pubMap); err != nil {
		t.Fatal(err)
	}
	return &testProofSigner{priv: priv, pubMap: pubMap}
}

func (s *testProofSigner) header(t *testing.T, dm *Manager, iat time.Time) http.Header {
	t.Helper()
	return s.headerFor(t, dm, iat, "https://pds.example.com/oauth/par")
}

func (s *testProofSigner) headerFor(t *testing.T, dm *Manager, iat time.Time, htu string) http.Header {
	t.Helper()
	return s.sign(t, dm, "dpop+jwt", iat, htu)
}

func (s *testProofSigner) headerWithTyp(t *testing.T, dm *Manager, typ string) http.Header {
	t.Helper()
	return s.sign(t, dm, typ, time.Now(), "https://pds.example.com/oauth/par")
}

func (s *testProofSigner) sign(t *testing.T, dm *Manager, typ string, iat time.Time, htu string) http.Header {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"jti": uuid.NewString(), "htm": http.MethodPost, "htu": htu,
		"iat": iat.Unix(), "nonce": dm.NextNonce(),
	})
	tok.Header["typ"] = typ
	tok.Header["jwk"] = s.pubMap
	proof, err := tok.SignedString(s.priv)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("DPoP", proof)
	return h
}

// A DPoP proof's jti must be remembered for as long as CheckProof would accept
// the proof, which depends on its iat. Checked at the exact boundary, for a
// client whose clock is right and for the latest iat CheckProof tolerates,
// which stays acceptable the longest.
func TestCheckProofReplayWindow(t *testing.T) {
	for _, ahead := range []time.Duration{-time.Minute, 0, constants.DpopClockTolerance} {
		t.Run(ahead.String(), func(t *testing.T) {
			dm := NewManager(ManagerArgs{NonceSecret: make([]byte, 32), Hostname: "pds.example.com"})
			t0 := time.Unix(time.Now().Unix(), 0)
			clock := &fakeClock{t: t0}
			dm.now = clock.now

			h := newTestProofSigner(t).header(t, dm, t0.Add(ahead))
			proof, err := dm.CheckProof(http.MethodPost, "/oauth/par", h, nil)
			if err != nil {
				t.Fatalf("first use: %v", err)
			}
			if err := dm.ConsumeParProof(proof, "client"); err != nil {
				t.Fatalf("first use: %v", err)
			}

			// The last instant the proof is acceptable on iat grounds: ages
			// are whole seconds, so it lasts until just before the next one.
			clock.advance(ahead + constants.DpopProofMaxAge + constants.DpopClockTolerance + time.Second - time.Nanosecond)
			proof, err = dm.CheckProof(http.MethodPost, "/oauth/par", h, nil)
			if err != nil {
				t.Fatalf("proof should still pass its iat check at the boundary: %v", err)
			}
			if err := dm.ConsumeParProof(proof, "client"); !errors.Is(err, ErrProofReplayed) {
				t.Fatalf("replay at the boundary: err = %v, want ErrProofReplayed", err)
			}

			// From then on CheckProof itself refuses it.
			clock.advance(time.Nanosecond)
			if _, err := dm.CheckProof(http.MethodPost, "/oauth/par", h, nil); err == nil || !strings.Contains(err.Error(), "too far in the past") {
				t.Fatalf("after the window: err = %v, want too far in the past", err)
			}

			// And the caches follow the manager's clock: once the proof can no
			// longer be accepted, the jti is soon forgotten.
			clock.advance(time.Second)
			if err := dm.ConsumeParProof(proof, "client"); err != nil {
				t.Fatalf("jti still held after its TTL on the manager's clock: %v", err)
			}
		})
	}
}

// CheckProof validates without recording, so a request that fails a later
// check does not use up a cache entry; the caller records the jti.
func TestCheckProofDoesNotRecord(t *testing.T) {
	dm := NewManager(ManagerArgs{NonceSecret: make([]byte, 32), Hostname: "pds.example.com"})
	h := newTestProofSigner(t).header(t, dm, time.Now())
	for i := 0; i < 2; i++ {
		if _, err := dm.CheckProof(http.MethodPost, "/oauth/par", h, nil); err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
	}
	if n := dm.oauthJTIs.Len(parProofPool) + dm.oauthJTIs.Len(tokenProofPool) + dm.resourceJTIs.Len(0); n != 0 {
		t.Fatalf("CheckProof recorded %d jtis", n)
	}
	proof, err := dm.CheckProof(http.MethodPost, "/oauth/par", h, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := dm.ConsumeParProof(proof, "client"); err != nil {
		t.Fatal(err)
	}
	if err := dm.ConsumeParProof(proof, "client"); !errors.Is(err, ErrProofReplayed) {
		t.Fatalf("second PAR use: err = %v, want ErrProofReplayed", err)
	}
	// Single-use across PAR and token.
	if err := dm.ConsumeTokenProof(proof, "did:plc:a"); !errors.Is(err, ErrProofReplayed) {
		t.Fatalf("PAR proof reused at token: err = %v, want ErrProofReplayed", err)
	}
}

// A full PAR pool refuses neither token requests nor resource requests.
func TestProofCachesAreSeparate(t *testing.T) {
	one := ReplayLimits{Max: 1, MaxPerNamespace: 1}
	dm := NewManager(ManagerArgs{NonceSecret: make([]byte, 32), Hostname: "pds.example.com", ParProofLimits: one, TokenProofLimits: one, ResourceProofLimits: one})
	s := newTestProofSigner(t)
	proofs := make([]*Proof, 4)
	for i := range proofs {
		p, err := dm.CheckProof(http.MethodPost, "/oauth/par", s.header(t, dm, time.Now()), nil)
		if err != nil {
			t.Fatal(err)
		}
		proofs[i] = p
	}
	if err := dm.ConsumeParProof(proofs[0], "client"); err != nil {
		t.Fatal(err)
	}
	if err := dm.ConsumeParProof(proofs[1], "client"); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("full PAR pool: err = %v, want ErrReplayCacheFull", err)
	}
	if err := dm.ConsumeTokenProof(proofs[2], "did:plc:a"); err != nil {
		t.Fatalf("a full PAR pool blocked token requests: %v", err)
	}
	if err := dm.ConsumeResourceProof(proofs[3], "did:plc:a"); err != nil {
		t.Fatalf("a full PAR pool blocked resource requests: %v", err)
	}
}

// The htu must name the request's path, not just its origin: a proof made
// for one endpoint is refused at another. Equivalent spellings of the same
// URL are accepted.
func TestCheckProofHtuPath(t *testing.T) {
	dm := NewManager(ManagerArgs{NonceSecret: make([]byte, 32), Hostname: "pds.example.com"})
	s := newTestProofSigner(t)
	for _, tt := range []struct {
		htu, reqURL string
		ok          bool
	}{
		{"https://pds.example.com/oauth/par", "/oauth/par", true},
		{"https://PDS.example.com:443/oauth/par", "/oauth/par", true},
		{"https://pds.example.com/oauth/par", "/oauth/par?x=1", true},
		{"https://pds.example.com/oauth/par?x=1#y", "/oauth/par", true},
		{"https://pds.example.com/oauth/./x/../par", "/oauth/par", true},
		{"https://pds.example.com/../oauth/par", "/oauth/par", true},
		{"https://pds.example.com/oauth/%2e%2E/oauth/par", "/oauth/par", true},
		{"https://pds.example.com/oauth/par/..", "/oauth/par", false},
		{"https://pds.example.com/oauth/par/.", "/oauth/par", false},
		{"https://pds.example.com/oauth%2Fpar", "/oauth/par", false},
		{"https://pds.example.com/oauth/token", "/oauth/par", false},
		{"https://pds.example.com/", "/oauth/par", false},
		{"https://pds.example.com/xrpc/com.atproto.server.getSession", "/xrpc/com.atproto.repo.createRecord", false},
		{"https://other.example.com/oauth/par", "/oauth/par", false},
	} {
		_, err := dm.CheckProof(http.MethodPost, tt.reqURL, s.headerFor(t, dm, time.Now(), tt.htu), nil)
		if tt.ok && err != nil {
			t.Errorf("htu %s at %s: %v", tt.htu, tt.reqURL, err)
		}
		if !tt.ok && (err == nil || !strings.Contains(err.Error(), "htu")) {
			t.Errorf("htu %s at %s: err = %v, want htu mismatch", tt.htu, tt.reqURL, err)
		}
	}
}

// The texts are the reference's: its own (dpop-manager.ts) and, after "Failed
// to verify DPoP proof: ", those of its JWT library.
func TestCheckProofErrorDescriptions(t *testing.T) {
	dm := NewManager(ManagerArgs{NonceSecret: make([]byte, 32), Hostname: "pds.example.com"})
	s := newTestProofSigner(t)
	now := time.Now().Unix()
	token := "access-token"
	type m = map[string]any
	for _, tt := range []struct {
		name  string
		edit  func(header, claims m)
		token *string
		want  string
		code  string
	}{
		{"no iat", func(_, c m) { delete(c, "iat") }, nil, `Failed to verify DPoP proof: missing required "iat" claim`, ""},
		{"iat not a number", func(_, c m) { c["iat"] = "now" }, nil, `Failed to verify DPoP proof: "iat" claim must be a number`, ""},
		{"old", func(_, c m) { c["iat"] = now - 300 }, nil, `Failed to verify DPoP proof: "iat" claim timestamp check failed (too far in the past)`, ""},
		{"future", func(_, c m) { c["iat"] = now + 300 }, nil, `Failed to verify DPoP proof: "iat" claim timestamp check failed (it should be in the past)`, ""},
		{"expired", func(_, c m) { c["exp"] = now - 300 }, nil, `Failed to verify DPoP proof: "exp" claim timestamp check failed`, ""},
		{"typ", func(h, _ m) { h["typ"] = "JWT" }, nil, `Failed to verify DPoP proof: unexpected "typ" JWT header value`, ""},
		{"no jwk", func(h, _ m) { delete(h, "jwk") }, nil, `Failed to verify DPoP proof: "jwk" (JSON Web Key) Header Parameter must be a JSON object`, ""},
		{"private jwk", func(h, _ m) {
			h["jwk"] = m{"kty": "EC", "crv": "P-256", "x": s.pubMap["x"], "y": s.pubMap["y"], "d": "AA"}
		}, nil, `Failed to verify DPoP proof: "jwk" (JSON Web Key) Header Parameter must be a public key`, ""},
		{"another key's jwk", func(h, _ m) { h["jwk"] = newTestProofSigner(t).pubMap }, nil, `Failed to verify DPoP proof: signature verification failed`, ""},
		{"bad jwk", func(h, _ m) { h["jwk"] = m{"kty": "EC", "crv": "P-256"} }, nil, `Failed to verify DPoP proof`, ""},
		{"crit", func(h, _ m) { h["crit"] = []string{"exp"} }, nil, `Failed to verify DPoP proof: Extension Header Parameter "exp" is not recognized`, ""},
		{"nonce type", func(_, c m) { c["nonce"] = 1 }, nil, `Invalid DPoP "nonce" type`, ""},
		{"no jti", func(_, c m) { delete(c, "jti") }, nil, `DPoP "jti" missing`, ""},
		{"htm", func(_, c m) { c["htm"] = "post" }, nil, `DPoP "htm" mismatch`, ""},
		{"no htu", func(_, c m) { delete(c, "htu") }, nil, `Invalid DPoP "htu" type`, ""},
		{"relative htu", func(_, c m) { c["htu"] = "/oauth/par" }, nil, `DPoP "htu" is not a valid URL`, ""},
		{"htu with credentials", func(_, c m) { c["htu"] = "https://u:p@pds.example.com/oauth/par" }, nil, `DPoP "htu" must not contain credentials`, ""},
		{"htu scheme", func(_, c m) { c["htu"] = "ftp://pds.example.com/oauth/par" }, nil, `DPoP "htu" must be http or https`, ""},
		{"htu", func(_, c m) { c["htu"] = "https://pds.example.com/oauth/token" }, nil, `DPoP "htu" mismatch`, ""},
		{"no nonce", func(_, c m) { delete(c, "nonce") }, nil, `Authorization server requires nonce in DPoP proof`, "use_dpop_nonce"},
		{"stale nonce", func(_, c m) { c["nonce"] = "stale" }, nil, `DPoP "nonce" mismatch`, "use_dpop_nonce"},
		{"no ath", func(_, _ m) {}, &token, `DPoP "ath" mismatch`, ""},
		{"ath", func(_, c m) { c["ath"] = "other" }, &token, `DPoP "ath" mismatch`, ""},
		{"ath without a token", func(_, c m) { c["ath"] = "other" }, nil, `DPoP "ath" claim not allowed`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			claims := jwt.MapClaims{
				"jti": uuid.NewString(), "htm": http.MethodPost, "htu": "https://pds.example.com/oauth/par",
				"iat": now, "nonce": dm.NextNonce(),
			}
			tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
			tok.Header["typ"] = "dpop+jwt"
			tok.Header["jwk"] = s.pubMap
			tt.edit(tok.Header, claims)
			proof, err := tok.SignedString(s.priv)
			if err != nil {
				t.Fatal(err)
			}
			assertProofError(t, dm, http.Header{"Dpop": {proof}}, tt.token, tt.code, tt.want)
		})
	}

	// Failures that are not about a signed proof's contents.
	valid := s.header(t, dm, time.Now()).Get("DPoP")
	withHeader := func(h map[string]any) string {
		h["typ"] = "dpop+jwt"
		b, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b) + valid[strings.Index(valid, "."):]
	}
	for _, tt := range []struct {
		name   string
		values []string
		want   string
	}{
		{"empty header", []string{""}, "DPoP header cannot be empty"},
		{"two proofs", []string{valid, valid}, "Failed to verify DPoP proof: Invalid Compact JWS"},
		{"not a JWT", []string{"junk"}, "Failed to verify DPoP proof: Invalid Compact JWS"},
		{"header not JSON", []string{"a.b.c"}, "Failed to verify DPoP proof: JWS Protected Header is invalid"},
		{"no alg", []string{withHeader(m{"jwk": s.pubMap})}, `Failed to verify DPoP proof: JWS "alg" (Algorithm) Header Parameter missing or invalid`},
		{"unsigned", []string{withHeader(m{"alg": "none", "jwk": s.pubMap})}, "Failed to verify DPoP proof: alg none is not supported either by JOSE or your javascript runtime"},
		{"symmetric alg", []string{withHeader(m{"alg": "HS256", "jwk": s.pubMap})}, "Failed to verify DPoP proof"},
		{"another key type's alg", []string{withHeader(m{"alg": "RS256", "jwk": s.pubMap})}, "Failed to verify DPoP proof"},
		{"no kty", []string{withHeader(m{"alg": "ES256", "jwk": m{}})}, `Failed to verify DPoP proof: Unsupported "kty" (Key Type) Parameter value`},
		{"symmetric key", []string{withHeader(m{"alg": "HS256", "jwk": m{"kty": "oct", "k": "AAAA"}})}, `Failed to verify DPoP proof: "jwk" (JSON Web Key) Header Parameter must be a public key`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assertProofError(t, dm, http.Header{"Dpop": tt.values}, nil, "", tt.want)
		})
	}
}

// assertProofError checks the error for a POST to /oauth/par. code "" means
// the 401 invalid_dpop_proof.
func assertProofError(t *testing.T, dm *Manager, h http.Header, token *string, code, want string) {
	t.Helper()
	status := 0 // oautherr's 400
	if code == "" {
		code, status = oautherr.InvalidDpopProof, http.StatusUnauthorized
	}
	_, err := dm.CheckProof(http.MethodPost, "/oauth/par", h, token)
	var oe *oautherr.Error
	if !errors.As(err, &oe) {
		t.Fatalf("err = %v, want an OAuth error", err)
	}
	if oe.Description != want || oe.Code != code || oe.Status != status {
		t.Errorf("got %d %s %q, want %d %s %q", oe.Status, oe.Code, oe.Description, status, code, want)
	}
	if errors.Is(err, ErrUseDpopNonce) != (code == "use_dpop_nonce") {
		t.Errorf("errors.Is(%v, ErrUseDpopNonce) is wrong", err)
	}
}

// As in the reference, typ is compared without case and without its optional
// "application/" prefix (RFC 7515 4.1.9).
func TestCheckProofTyp(t *testing.T) {
	dm := NewManager(ManagerArgs{NonceSecret: make([]byte, 32), Hostname: "pds.example.com"})
	s := newTestProofSigner(t)
	for typ, ok := range map[string]bool{
		"dpop+jwt": true, "application/dpop+jwt": true, "DPoP+JWT": true,
		"JWT": false, "": false, "application/application/dpop+jwt": false, "text/dpop+jwt": false,
	} {
		_, err := dm.CheckProof(http.MethodPost, "/oauth/par", s.headerWithTyp(t, dm, typ), nil)
		if (err == nil) != ok {
			t.Errorf("typ %q: %v", typ, err)
		}
	}
}
