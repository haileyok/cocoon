package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/identity"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

const hardeningLxm = "com.atproto.server.createAccount"

func signJWTWithHeader(t *testing.T, key signer, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sig, err := key.HashAndSign([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// hardeningServer serves one issuer, did:plc:issuer..., from the cache.
func hardeningServer(t *testing.T, pub atcrypto.PublicKey, h *http.Client, bc identity.BackingCache) (*Server, string) {
	t.Helper()
	const did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
	if err := bc.PutDoc(did, &identity.DidDoc{Id: did, VerificationMethods: []identity.DidDocVerificationMethod{{
		Id: did + "#atproto", Type: "Multikey", Controller: did, PublicKeyMultibase: pub.Multibase(),
	}}}); err != nil {
		t.Fatal(err)
	}
	return &Server{config: &config{Did: testDid}, passport: identity.NewPassport(h, bc)}, did
}

func hardeningClaims(iss string) map[string]any {
	return map[string]any{"iss": iss, "aud": testDid, "lxm": hardeningLxm, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
}

// golang-jwt's MapClaims.Valid treats an exp of 0 as no exp at all, so a
// correctly signed token with "exp": 0 used to be accepted and never expire.
// The reference PDS compares now > exp, which refuses it.
func TestServiceAuthRejectsZeroExp(t *testing.T) {
	k, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	s, did := hardeningServer(t, k.PublicKey(), &http.Client{Transport: parityStub{}}, identity.NewMemCache(10))

	ok := signJWT(t, k, "ES256", hardeningClaims(did), nil)
	if _, err := s.validateServiceAuth(t.Context(), ok, hardeningLxm); err != nil {
		t.Fatalf("control token refused: %v", err)
	}
	for name, exp := range map[string]any{"0": 0, "0.0": 0.0, "-1": -1, "1": 1} {
		c := hardeningClaims(did)
		c["exp"] = exp
		tok := signJWT(t, k, "ES256", c, nil)
		if _, err := s.validateServiceAuth(t.Context(), tok, hardeningLxm); err == nil {
			t.Errorf("exp %s accepted", name)
		}
		if err := validateServiceAuthClaims(jwt.MapClaims{"iss": did, "aud": testDid, "lxm": hardeningLxm, "exp": exp}, testDid, hardeningLxm); err == nil {
			t.Errorf("validateServiceAuthClaims: exp %s accepted", name)
		}
	}
}

type countingCache struct {
	identity.BackingCache
	gets atomic.Int64
}

func (c *countingCache) GetDoc(did string) (*identity.DidDoc, bool) {
	c.gets.Add(1)
	return c.BackingCache.GetDoc(did)
}

type countingTransport struct{ n atomic.Int64 }

func (c *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}, Request: req}, nil
}

// A token that would be refused on its claims alone must be refused before
// the issuer's DID document is looked up: otherwise anyone can make this PDS
// fetch an arbitrary did:web or did:plc document without holding any key.
func TestServiceAuthRejectsBeforeResolvingIssuer(t *testing.T) {
	k, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	cache := &countingCache{BackingCache: identity.NewMemCache(10)}
	tr := &countingTransport{}
	s, cachedDid := hardeningServer(t, k.PublicKey(), &http.Client{Transport: tr}, cache)
	lookups := func() int64 { return cache.gets.Load() + tr.n.Load() }

	// Controls: a well-formed token does look its issuer up, whether cached
	// or not, so a zero count below means the lookup was skipped.
	if _, err := s.validateServiceAuth(t.Context(), signJWT(t, k, "ES256", hardeningClaims(cachedDid), nil), hardeningLxm); err != nil {
		t.Fatalf("control token refused: %v", err)
	}
	if lookups() == 0 {
		t.Fatal("control: valid token caused no lookup; the counter is not wired in")
	}
	const remote = "did:web:attacker.example"
	before := lookups()
	if _, err := s.validateServiceAuth(t.Context(), signJWT(t, k, "ES256", hardeningClaims(remote), nil), hardeningLxm); err == nil {
		t.Fatal("token from an unresolvable issuer accepted")
	}
	if tr.n.Load() == 0 || lookups() == before {
		t.Fatal("control: uncached issuer was not fetched")
	}

	for name, override := range map[string]map[string]any{
		"expired":    {"exp": time.Now().Add(-time.Minute).Unix()},
		"exp 0":      {"exp": 0},
		"no exp":     {"exp": nil},
		"wrong aud":  {"aud": "did:web:other.test"},
		"wrong lxm":  {"lxm": "com.atproto.repo.createRecord"},
		"no iss":     {"iss": nil},
		"iss no did": {"iss": "https://attacker.example"},
		"nbf future": {"nbf": time.Now().Add(time.Hour).Unix()},
		"iat future": {"iat": time.Now().Add(time.Hour).Unix()},
	} {
		c := hardeningClaims(remote)
		for k, v := range override {
			if v == nil {
				delete(c, k)
			} else {
				c[k] = v
			}
		}
		before := lookups()
		if _, err := s.validateServiceAuth(t.Context(), signJWT(t, k, "ES256", c, nil), hardeningLxm); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if n := lookups() - before; n != 0 {
			t.Errorf("%s: issuer looked up %d times before the token was refused", name, n)
		}
	}
	for _, typ := range []string{"at+jwt", "refresh+jwt", "dpop+jwt"} {
		before := lookups()
		tok := signJWTWithHeader(t, k, map[string]any{"alg": "ES256", "typ": typ}, hardeningClaims(remote))
		if _, err := s.validateServiceAuth(t.Context(), tok, hardeningLxm); err == nil {
			t.Errorf("typ %s: accepted", typ)
		}
		if n := lookups() - before; n != 0 {
			t.Errorf("typ %s: issuer looked up %d times before the token was refused", typ, n)
		}
	}
}

// The reference PDS refuses OAuth access tokens, its refresh tokens and DPoP
// proofs as service tokens, whatever they are signed with.
func TestServiceAuthRejectsDisallowedTyp(t *testing.T) {
	k, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	s, did := hardeningServer(t, k.PublicKey(), &http.Client{Transport: parityStub{}}, identity.NewMemCache(10))
	for _, tc := range []struct {
		typ any
		ok  bool
	}{
		{"JWT", true},
		{nil, true},
		{"at+jwt", false},
		{"refresh+jwt", false},
		{"dpop+jwt", false},
		{"atproto-space-delegation+jwt", false},
		{"atproto-space-credential+jwt", false},
	} {
		header := map[string]any{"alg": "ES256K"}
		if tc.typ != nil {
			header["typ"] = tc.typ
		}
		tok := signJWTWithHeader(t, k, header, hardeningClaims(did))
		_, err := s.validateServiceAuth(t.Context(), tok, hardeningLxm)
		if tc.ok && err != nil {
			t.Errorf("typ %v refused: %v", tc.typ, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("typ %v accepted", tc.typ)
		}
	}
}

// The registered ES256K method is reachable from any jwt.Parse caller whose
// key func returns an atcrypto key. It must verify only with a secp256k1 key;
// verifying with whatever key it is handed would let a P-256 signature pass
// under an ES256K header.
func TestES256KMethodRefusesNonK256Keys(t *testing.T) {
	k256, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	p256, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"exp": time.Now().Add(time.Minute).Unix()}
	parse := func(tok string, key any) error {
		_, err := jwt.Parse(tok, func(*jwt.Token) (any, error) { return key, nil })
		return err
	}
	if err := parse(signJWT(t, k256, "ES256K", claims, nil), k256.PublicKey()); err != nil {
		t.Fatalf("control: ES256K with a K-256 key refused: %v", err)
	}
	if err := parse(signJWT(t, p256, "ES256K", claims, nil), p256.PublicKey()); err == nil {
		t.Fatal("ES256K header verified with a P-256 key")
	}
	if err := parse(signJWT(t, k256, "ES256K", claims, nil), k256); err == nil {
		t.Fatal("ES256K verified with a private key value")
	}
}
