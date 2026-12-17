package dpop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/google/uuid"
	"github.com/haileyok/cocoon/oauth/constants"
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
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"jti": uuid.NewString(), "htm": http.MethodPost, "htu": htu,
		"iat": iat.Unix(), "nonce": dm.NextNonce(),
	})
	tok.Header["typ"] = "dpop+jwt"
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
