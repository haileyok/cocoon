package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	// Only ES256 and ES256K can verify; any other alg is refused unresolved.
	for _, alg := range []string{"none", "HS256", "ES384", "RS256", "EdDSA", ""} {
		before := lookups()
		tok := signJWTWithHeader(t, k, map[string]any{"alg": alg, "typ": "JWT"}, hardeningClaims(remote))
		if _, err := s.validateServiceAuth(t.Context(), tok, hardeningLxm); err == nil {
			t.Errorf("alg %q: accepted", alg)
		}
		if n := lookups() - before; n != 0 {
			t.Errorf("alg %q: issuer looked up %d times before the token was refused", alg, n)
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

// The reference checks neither iat nor nbf. cocoon checked both with no
// leeway, so a token from an issuer whose clock ran a second or two ahead
// was refused, and createAccount for a migrating user failed intermittently.
func TestServiceAuthIgnoresIatAndNbf(t *testing.T) {
	k, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	s, did := hardeningServer(t, k.PublicKey(), &http.Client{Transport: parityStub{}}, identity.NewMemCache(10))
	for name, override := range map[string]map[string]any{
		"iat now+2s":  {"iat": time.Now().Add(2 * time.Second).Unix()},
		"iat now+1m":  {"iat": time.Now().Add(time.Minute).Unix()},
		"nbf now+2s":  {"nbf": time.Now().Add(2 * time.Second).Unix()},
		"no iat":      {"iat": nil},
		"string iat":  {"iat": "soon"},
		"iat past":    {"iat": time.Now().Add(-time.Hour).Unix()},
		"nbf in past": {"nbf": time.Now().Add(-time.Minute).Unix()},
	} {
		c := hardeningClaims(did)
		for k, v := range override {
			if v == nil {
				delete(c, k)
			} else {
				c[k] = v
			}
		}
		if _, err := s.validateServiceAuth(t.Context(), signJWT(t, k, "ES256", c, nil), hardeningLxm); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	// exp is still enforced.
	c := hardeningClaims(did)
	c["exp"] = time.Now().Add(-time.Second).Unix()
	if _, err := s.validateServiceAuth(t.Context(), signJWT(t, k, "ES256", c, nil), hardeningLxm); err == nil {
		t.Error("expired token accepted")
	}
}

// docTransport serves one DID document for every request and counts them.
type docTransport struct {
	n   atomic.Int64
	doc atomic.Pointer[identity.DidDoc]
}

func (d *docTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	d.n.Add(1)
	b, _ := json.Marshal(d.doc.Load())
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(b))), Header: http.Header{"Content-Type": {"application/json"}}, Request: req}, nil
}

func docFor(did string, pub atcrypto.PublicKey) *identity.DidDoc {
	return &identity.DidDoc{Id: did, VerificationMethods: []identity.DidDocVerificationMethod{{
		Id: did + "#atproto", Type: "Multikey", Controller: did, PublicKeyMultibase: pub.Multibase(),
	}}}
}

// As in the reference, a signature that fails against the cached key is
// retried once against a freshly fetched DID document, so an issuer that
// just rotated its key is not refused until the cache expires. The refetch
// is bounded per issuer, so badly signed tokens cannot each force a fetch.
func TestServiceAuthRefetchesKeyOnceAfterRotation(t *testing.T) {
	const did = "did:web:issuer.example.com"
	oldKey, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	other, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc(did, docFor(did, oldKey.PublicKey())); err != nil {
		t.Fatal(err)
	}
	tr := &docTransport{}
	tr.doc.Store(docFor(did, newKey.PublicKey()))
	s := &Server{config: &config{Did: testDid}, passport: identity.NewPassport(&http.Client{Transport: tr}, cache)}
	validate := func(key signer, alg string) error {
		_, err := s.validateServiceAuth(t.Context(), signJWT(t, key, alg, hardeningClaims(did), nil), hardeningLxm)
		return err
	}

	// Signed with the rotated-in key, while the cache still holds the old one:
	// accepted after exactly one refetch, which also refreshes the cache.
	if err := validate(newKey, "ES256"); err != nil {
		t.Fatalf("token signed with the rotated key refused: %v", err)
	}
	if n := tr.n.Load(); n != 1 {
		t.Fatalf("want 1 refetch, got %d", n)
	}
	if err := validate(newKey, "ES256"); err != nil || tr.n.Load() != 1 {
		t.Fatalf("second token: err=%v fetches=%d, want cached key", err, tr.n.Load())
	}

	// A flood of badly signed tokens for the same issuer: the refetch is
	// spent, so none of them reaches the network.
	for range 50 {
		if err := validate(other, "ES256"); err == nil {
			t.Fatal("token signed with an unrelated key accepted")
		}
	}
	if n := tr.n.Load(); n != 1 {
		t.Fatalf("bad signatures caused %d refetches within the interval, want none", n-1)
	}

	// Once the interval has passed, one more refetch is allowed.
	s.serviceAuthRefresh.age(serviceAuthRefreshInterval)
	for range 5 {
		_ = validate(other, "ES256")
	}
	if n := tr.n.Load(); n != 2 {
		t.Fatalf("after the interval: %d fetches, want 2", n)
	}

	// The same holds for a rotation on the same curve, where the cached key
	// fails on the signature itself rather than on the alg.
	const did2 = "did:web:issuer2.example.com"
	sameCurveOld, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.PutDoc(did2, docFor(did2, sameCurveOld.PublicKey())); err != nil {
		t.Fatal(err)
	}
	tr.doc.Store(docFor(did2, newKey.PublicKey()))
	if _, err := s.validateServiceAuth(t.Context(), signJWT(t, newKey, "ES256", hardeningClaims(did2), nil), hardeningLxm); err != nil {
		t.Fatalf("same-curve rotation refused: %v", err)
	}
	if n := tr.n.Load(); n != 3 {
		t.Fatalf("same-curve rotation: %d fetches, want 3", n)
	}
}

func TestRefreshLimiterBounded(t *testing.T) {
	var l refreshLimiter
	now := time.Now()
	for i := range serviceAuthRefreshMax {
		if !l.take(fmt.Sprintf("did:plc:%d", i), now) {
			t.Fatalf("take %d refused below the cap", i)
		}
	}
	if l.take("did:plc:new", now) {
		t.Fatal("take allowed past the cap")
	}
	if !l.take("did:plc:new", now.Add(serviceAuthRefreshInterval)) {
		t.Fatal("take refused after entries aged out")
	}
	if len(l.last) != 1 {
		t.Fatalf("expired entries not pruned: %d left", len(l.last))
	}
}

// age moves every entry d into the past, as if d had elapsed.
func (l *refreshLimiter) age(d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, t := range l.last {
		l.last[k] = t.Add(-d)
	}
	for i := range l.queue {
		l.queue[i].at = l.queue[i].at.Add(-d)
	}
}

// When the limiter is full, take must not rescan every tracked issuer: an
// attacker who keeps it full (10000 did:web hosts) would otherwise make each
// call walk the whole map under the global mutex.
func TestRefreshLimiterFullDoesNotRescan(t *testing.T) {
	var l refreshLimiter
	t0 := time.Now()
	for i := range serviceAuthRefreshMax {
		if !l.take(fmt.Sprintf("did:plc:a%d", i), t0) {
			t.Fatalf("take %d refused below the cap", i)
		}
	}
	before := l.examined
	const calls = 1000
	for i := range calls {
		if l.take(fmt.Sprintf("did:plc:b%d", i), t0.Add(time.Second)) {
			t.Fatal("take allowed past the cap")
		}
	}
	if n := l.examined - before; n > calls {
		t.Fatalf("%d refused calls examined %d entries, want at most one each", calls, n)
	}

	// Staggered expiry: entries taken a millisecond apart age out one at a
	// time, and each call prunes only what has expired.
	var s refreshLimiter
	for i := range serviceAuthRefreshMax {
		s.take(fmt.Sprintf("did:plc:a%d", i), t0.Add(time.Duration(i)*time.Millisecond))
	}
	before = s.examined
	for i := range calls {
		now := t0.Add(serviceAuthRefreshInterval + time.Duration(i)*time.Millisecond)
		if !s.take(fmt.Sprintf("did:plc:b%d", i), now) {
			t.Fatalf("staggered take %d refused after an entry expired", i)
		}
	}
	if n := s.examined - before; n > 3*calls {
		t.Fatalf("%d staggered calls examined %d entries, want O(calls)", calls, n)
	}
	if len(s.last) != serviceAuthRefreshMax || len(s.queue)-s.head != serviceAuthRefreshMax {
		t.Fatalf("map %d, queue %d: want both %d", len(s.last), len(s.queue)-s.head, serviceAuthRefreshMax)
	}
}

// The atproto DID spec: DIDs are case-sensitive, and implementations should
// reject invalid casing. A did:web with uppercase letters names the same host
// as its lowercase form, so accepting it would give one host any number of
// issuer identities, identity cache entries and refetch allowances.
func TestServiceAuthRejectsUppercaseIssuer(t *testing.T) {
	k, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	cache := &countingCache{BackingCache: identity.NewMemCache(10)}
	tr := &countingTransport{}
	s := &Server{config: &config{Did: testDid}, passport: identity.NewPassport(&http.Client{Transport: tr}, cache)}
	const lower, upper = "did:web:issuer.example.com", "did:web:Issuer.Example.com"
	for _, did := range []string{lower, upper} {
		if err := cache.PutDoc(did, docFor(did, k.PublicKey())); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.validateServiceAuth(t.Context(), signJWT(t, k, "ES256", hardeningClaims(lower), nil), hardeningLxm); err != nil {
		t.Fatalf("control: lowercase issuer refused: %v", err)
	}
	before := cache.gets.Load() + tr.n.Load()
	if _, err := s.validateServiceAuth(t.Context(), signJWT(t, k, "ES256", hardeningClaims(upper), nil), hardeningLxm); err == nil {
		t.Error("uppercase did:web issuer accepted")
	}
	if _, err := s.validateServiceAuth(t.Context(), signJWT(t, k, "ES256", hardeningClaims("did:web:ATTACKER.example"), nil), hardeningLxm); err == nil {
		t.Error("uppercase uncached did:web issuer accepted")
	}
	if n := cache.gets.Load() + tr.n.Load() - before; n != 0 {
		t.Errorf("uppercase issuers looked up %d times", n)
	}

	for did, ok := range map[string]bool{
		lower:                              true,
		"did:plc:ewvi7nxzyoun6zhxrhs64oiz": true,
		"did:web:localhost%3A2583":         true,
		"did:key:zQ3shOK":                  true, // not resolvable, but not ours to case-check
		upper:                              false,
		"did:web:ISSUER.EXAMPLE.COM":       false,
		"did:plc:EWVI7NXZYOUN6ZHXRHS64OIZ": false,
		"did:web:localhost%3a2583X":        false,
		"not a did":                        false,
	} {
		if err := validServiceAuthIssuer(did); (err == nil) != ok {
			t.Errorf("validServiceAuthIssuer(%q) = %v, want ok=%v", did, err, ok)
		}
	}
}

func spaceServiceAuth(t *testing.T, s *Server, tok string) error {
	t.Helper()
	c, _ := newRequestContext(http.MethodPost, "/xrpc/"+hardeningLxm, "", map[string]string{"Authorization": "Bearer " + tok})
	_, err := s.verifyServiceAuth(c, hardeningLxm)
	return err
}

// The space notify endpoints' verifyServiceAuth follows the same order as
// validateServiceAuth: the cached key, then one bounded refetch. It used to
// refetch on every failed signature, and to give up without refetching when
// the alg did not match the cached key, refusing an issuer that had rotated
// to the other curve until the cache expired.
func TestSpaceServiceAuthRefetch(t *testing.T) {
	const did = "did:web:space-issuer.example.com"
	oldKey, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	other, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc(did, docFor(did, oldKey.PublicKey())); err != nil {
		t.Fatal(err)
	}
	tr := &docTransport{}
	tr.doc.Store(docFor(did, newKey.PublicKey()))
	s := &Server{config: &config{Did: testDid}, passport: identity.NewPassport(&http.Client{Transport: tr}, cache)}

	if err := spaceServiceAuth(t, s, signJWT(t, newKey, "ES256", hardeningClaims(did), nil)); err != nil {
		t.Fatalf("token signed with the key rotated to the other curve refused: %v", err)
	}
	if n := tr.n.Load(); n != 1 {
		t.Fatalf("want 1 refetch, got %d", n)
	}
	for range 50 {
		if err := spaceServiceAuth(t, s, signJWT(t, other, "ES256", hardeningClaims(did), nil)); err == nil {
			t.Fatal("token signed with an unrelated key accepted")
		}
	}
	if n := tr.n.Load(); n != 1 {
		t.Fatalf("bad signatures caused %d refetches within the interval, want none", n-1)
	}

	// Cheap refusals: no lookup at all.
	counting := &countingCache{BackingCache: identity.NewMemCache(10)}
	ct := &countingTransport{}
	s2 := &Server{config: &config{Did: testDid}, passport: identity.NewPassport(&http.Client{Transport: ct}, counting)}
	for name, tok := range map[string]string{
		"alg none":      signJWTWithHeader(t, other, map[string]any{"alg": "none"}, hardeningClaims(did)),
		"alg HS256":     signJWTWithHeader(t, other, map[string]any{"alg": "HS256"}, hardeningClaims(did)),
		"uppercase iss": signJWT(t, other, "ES256", hardeningClaims("did:web:Space-Issuer.example.com"), nil),
	} {
		if err := spaceServiceAuth(t, s2, tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if n := counting.gets.Load() + ct.n.Load(); n != 0 {
			t.Errorf("%s: issuer looked up %d times", name, n)
		}
	}
}
