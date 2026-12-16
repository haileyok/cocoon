package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	secp256k1secec "gitlab.com/yawning/secp256k1-voi/secec"
)

// secp256k1N is the order of the secp256k1 group.
var secp256k1N, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)

const legacyServiceTokenTarget = "/xrpc/com.atproto.repo.uploadBlob"

// runServiceTokenMiddleware drives handleLegacySessionMiddleware with a bearer
// token on uploadBlob, the method that accepts a user's own service token.
func runServiceTokenMiddleware(t *testing.T, s *Server, token string) (called bool, rec *httptest.ResponseRecorder) {
	t.Helper()
	next := func(c echo.Context) error {
		called = true
		return c.String(http.StatusOK, "ok")
	}
	c, rec := newRequestContext(http.MethodPost, legacyServiceTokenTarget, "", map[string]string{
		"authorization": "Bearer " + token,
	})
	if err := s.handleLegacySessionMiddleware(next)(c); err != nil {
		c.Error(err)
	}
	return called, rec
}

// legacyServiceClaims are the claims of a valid service token for uploadBlob.
func legacyServiceClaims(s *Server, iss string, exp time.Time) map[string]any {
	return map[string]any{
		"iss": iss,
		"aud": s.config.Did,
		"lxm": "com.atproto.repo.uploadBlob",
		"iat": time.Now().Unix(),
		"exp": exp.Unix(),
		"jti": "test-jti",
	}
}

// signingInput encodes header and claims as a JWT's first two segments.
func signingInput(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	p, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
}

// withSig appends a raw (r || s) signature, each a 32-byte big-endian value.
func withSig(input string, r, s *big.Int) string {
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// signES256K signs input with key and returns (r, s).
func signES256K(t *testing.T, key []byte, input string) (*big.Int, *big.Int) {
	t.Helper()
	sk, err := secp256k1secec.NewPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(input))
	R, S, _, err := sk.SignRaw(rand.Reader, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return new(big.Int).SetBytes(R.Bytes()), new(big.Int).SetBytes(S.Bytes())
}

func wantAuthRequired(t *testing.T, called bool, rec *httptest.ResponseRecorder, name string) {
	t.Helper()
	if called {
		t.Fatal("next handler reached")
	}
	if rec.Code != http.StatusUnauthorized || errorName(rec) != name {
		t.Fatalf("got %d %s, want 401 %s", rec.Code, rec.Body.String(), name)
	}
}

func wantAccepted(t *testing.T, called bool, rec *httptest.ResponseRecorder) {
	t.Helper()
	if !called || rec.Code != http.StatusOK {
		t.Fatalf("got called=%v %d %s, want the handler reached", called, rec.Code, rec.Body.String())
	}
}

// The reference refuses a service token whose typ marks it as an OAuth access
// token, a refresh token or a DPoP proof (xrpc-server auth.ts verifyJwt).
func TestLegacyServiceTokenRefusesTyp(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "typ.pds.test")
	claims := legacyServiceClaims(s, acct.Did, time.Now().Add(time.Minute))

	sign := func(typ string) string {
		input := signingInput(t, map[string]any{"alg": "ES256K", "typ": typ}, claims)
		r, sv := signES256K(t, acct.SigningKey, input)
		return withSig(input, r, sv)
	}

	for _, typ := range []string{"at+jwt", "refresh+jwt", "dpop+jwt"} {
		t.Run(typ, func(t *testing.T) {
			called, rec := runServiceTokenMiddleware(t, s, sign(typ))
			wantAuthRequired(t, called, rec, "BadJwtType")
		})
	}
	t.Run("JWT accepted", func(t *testing.T) {
		called, rec := runServiceTokenMiddleware(t, s, sign("JWT"))
		wantAccepted(t, called, rec)
	})
}

// A service token whose signature does not verify is an authentication
// failure (401 BadJwtSignature, as in the reference), not a server error.
func TestLegacyServiceTokenBadSignatureIsAuthError(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "badsig.pds.test")
	other := s.createTestAccount(t, "other.pds.test")
	header := map[string]any{"alg": "ES256K", "typ": "JWT"}
	input := signingInput(t, header, legacyServiceClaims(s, acct.Did, time.Now().Add(time.Minute)))

	t.Run("signed by another key", func(t *testing.T) {
		r, sv := signES256K(t, other.SigningKey, input)
		called, rec := runServiceTokenMiddleware(t, s, withSig(input, r, sv))
		wantAuthRequired(t, called, rec, "BadJwtSignature")
	})
	t.Run("short signature", func(t *testing.T) {
		called, rec := runServiceTokenMiddleware(t, s, input+"."+base64.RawURLEncoding.EncodeToString(make([]byte, 10)))
		wantAuthRequired(t, called, rec, "BadJwtSignature")
	})
	t.Run("signature not base64url", func(t *testing.T) {
		called, rec := runServiceTokenMiddleware(t, s, input+".!!!!")
		wantAuthRequired(t, called, rec, "BadJwtSignature")
	})
}

// keyForUnitS returns a private key under which (r, 1) is a valid signature of
// input, with r < n. s = 1 is small enough that s + n still fits in 32 bytes,
// which is what a scalar reduced mod n would accept as the same signature.
func keyForUnitS(t *testing.T, input string) (key []byte, r *big.Int) {
	t.Helper()
	hash := sha256.Sum256([]byte(input))
	z := new(big.Int).Mod(new(big.Int).SetBytes(hash[:]), secp256k1N)
	for {
		kp, err := secp256k1secec.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		k := new(big.Int).SetBytes(kp.Bytes())
		// R = kG; r = R.x mod n. The uncompressed encoding is 0x04 || x || y.
		r = new(big.Int).Mod(new(big.Int).SetBytes(kp.PublicKey().Bytes()[1:33]), secp256k1N)
		// s = k^-1 (z + r d) = 1  =>  d = (k - z) r^-1.
		d := new(big.Int).Sub(k, z)
		d.Mul(d, new(big.Int).ModInverse(r, secp256k1N))
		d.Mod(d, secp256k1N)
		if d.Sign() == 0 {
			continue
		}
		key = d.FillBytes(make([]byte, 32))
		if _, err := secp256k1secec.NewPrivateKey(key); err != nil {
			continue
		}
		return key, r
	}
}

// r and s must be canonical, in [1, n). Reducing them mod n let s + n verify as
// s: a second encoding of the same signature. High-S stays accepted, as the
// reference verifies service tokens with allowMalleableSig.
func TestLegacyServiceTokenNonCanonicalSignature(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	acct := s.createTestAccount(t, "malleable.pds.test")
	input := signingInput(t, map[string]any{"alg": "ES256K", "typ": "JWT"}, legacyServiceClaims(s, acct.Did, time.Now().Add(time.Minute)))

	key, r := keyForUnitS(t, input)
	if err := s.db.Exec(ctx, "UPDATE repos SET signing_key = ? WHERE did = ?", nil, key, acct.Did).Error; err != nil {
		t.Fatalf("set signing key: %v", err)
	}
	one := big.NewInt(1)

	t.Run("canonical accepted", func(t *testing.T) {
		called, rec := runServiceTokenMiddleware(t, s, withSig(input, r, one))
		wantAccepted(t, called, rec)
	})
	t.Run("s + n refused", func(t *testing.T) {
		called, rec := runServiceTokenMiddleware(t, s, withSig(input, r, new(big.Int).Add(one, secp256k1N)))
		wantAuthRequired(t, called, rec, "BadJwtSignature")
	})
	t.Run("high-S accepted", func(t *testing.T) {
		// (r, n - s) is the other valid signature; the reference allows it.
		called, rec := runServiceTokenMiddleware(t, s, withSig(input, r, new(big.Int).Sub(secp256k1N, one)))
		wantAccepted(t, called, rec)
	})
}

func TestParseES256KSignature(t *testing.T) {
	enc := func(r, s *big.Int) string {
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return base64.RawURLEncoding.EncodeToString(sig)
	}
	one, zero := big.NewInt(1), big.NewInt(0)
	nPlus1 := new(big.Int).Add(secp256k1N, one)
	nMinus1 := new(big.Int).Sub(secp256k1N, one)

	for _, tc := range []struct {
		name string
		r, s *big.Int
		ok   bool
	}{
		{"canonical", one, one, true},
		{"high s", one, nMinus1, true},
		{"r = n", secp256k1N, one, false},
		{"s = n", one, secp256k1N, false},
		{"r = n + 1", nPlus1, one, false},
		{"s = n + 1", one, nPlus1, false},
		{"r = 0", zero, one, false},
		{"s = 0", one, zero, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, s, err := parseES256KSignature(enc(tc.r, tc.s))
			if tc.ok != (err == nil) {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
			if err == nil && (new(big.Int).SetBytes(r.Bytes()).Cmp(tc.r) != 0 || new(big.Int).SetBytes(s.Bytes()).Cmp(tc.s) != 0) {
				t.Fatal("parsed values differ from the encoding")
			}
		})
	}
}

// Cheap claim checks come before the repo lookup: an expired token is
// reported as expired whatever its iss, and an unknown iss is an
// authentication failure rather than a server error.
func TestLegacyServiceTokenClaimsBeforeRepoLookup(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "order.pds.test")
	header := map[string]any{"alg": "ES256K", "typ": "JWT"}
	const stranger = "did:plc:notanaccountherexxxxxxxx"

	sign := func(claims map[string]any) string {
		input := signingInput(t, header, claims)
		r, sv := signES256K(t, acct.SigningKey, input)
		return withSig(input, r, sv)
	}

	t.Run("expired, unknown iss", func(t *testing.T) {
		called, rec := runServiceTokenMiddleware(t, s, sign(legacyServiceClaims(s, stranger, time.Now().Add(-time.Minute))))
		if called || rec.Code != http.StatusBadRequest || errorName(rec) != "ExpiredToken" {
			t.Fatalf("got called=%v %d %s, want 400 ExpiredToken", called, rec.Code, rec.Body.String())
		}
	})
	t.Run("missing exp", func(t *testing.T) {
		claims := legacyServiceClaims(s, acct.Did, time.Now())
		delete(claims, "exp")
		called, rec := runServiceTokenMiddleware(t, s, sign(claims))
		wantAuthRequired(t, called, rec, "BadJwt")
	})
	t.Run("unknown iss", func(t *testing.T) {
		called, rec := runServiceTokenMiddleware(t, s, sign(legacyServiceClaims(s, stranger, time.Now().Add(time.Minute))))
		wantAuthRequired(t, called, rec, "BadJwtIss")
	})
}

// A stored signing key that won't load is a server fault, answered with the
// XRPC error shape and logged, rather than a raw error handed to echo.
func TestLegacyServiceTokenBadStoredKeyIsServerError(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	acct := s.createTestAccount(t, "badkey.pds.test")
	input := signingInput(t, map[string]any{"alg": "ES256K", "typ": "JWT"}, legacyServiceClaims(s, acct.Did, time.Now().Add(time.Minute)))
	r, sv := signES256K(t, acct.SigningKey, input)

	if err := s.db.Exec(ctx, "UPDATE repos SET signing_key = ? WHERE did = ?", nil, []byte("not a key"), acct.Did).Error; err != nil {
		t.Fatalf("corrupt signing key: %v", err)
	}
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))

	called, rec := runServiceTokenMiddleware(t, s, withSig(input, r, sv))
	if called || rec.Code != http.StatusInternalServerError || errorName(rec) != "Internal server error" {
		t.Fatalf("got called=%v %d %s, want 500 Internal server error", called, rec.Code, rec.Body.String())
	}
	if !strings.Contains(logs.String(), "can't load repo signing key") {
		t.Fatalf("key failure not logged: %s", logs.String())
	}
}

// A service token without a string iss is logged as such, not with an
// unrelated error value left over from parsing.
func TestLegacyServiceTokenMissingIssLog(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "noiss.pds.test")
	claims := legacyServiceClaims(s, acct.Did, time.Now().Add(time.Minute))
	delete(claims, "iss")
	input := signingInput(t, map[string]any{"alg": "ES256K", "typ": "JWT"}, claims)
	r, sv := signES256K(t, acct.SigningKey, input)

	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))

	called, rec := runServiceTokenMiddleware(t, s, withSig(input, r, sv))
	if called || rec.Code != http.StatusBadRequest {
		t.Fatalf("got called=%v %d %s, want 400", called, rec.Code, rec.Body.String())
	}
	if !strings.Contains(logs.String(), "iss is missing or not a string") || strings.Contains(logs.String(), "error=") {
		t.Fatalf("unexpected log: %s", logs.String())
	}
}
