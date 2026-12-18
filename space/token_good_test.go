package space

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/sigmemo"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// TestVerifyRememberedToken: a signature that is remembered only saves
// verifying it again. All else about the token is checked as ever.
func TestVerifyRememberedToken(t *testing.T) {
	k256 := func() *atcrypto.K256PrivateKey {
		k, err := atcrypto.GenerateK256()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	key, other := k256(), k256()
	bound, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	const iss = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	sub := "at:space/" + iss + "/com.example.group/x"
	now := time.Now()
	token := func(key atcrypto.PrivateKey) string {
		s, err := CreateSpaceToken(TokenCredential, CreateTokenOpts{Iss: iss, Sub: sub, KeyID: bound.PublicKey().DIDKey(), Now: now}, key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	jwt := token(key)
	keyIs := func(k atcrypto.PrivateKey) SigningKeyFunc {
		return func(string, bool) (string, error) { return k.PublicKey().DIDKey(), nil }
	}
	good := sigmemo.New(1 << 16)
	verify := func(jwt string, opts VerifyTokenOpts) string {
		t.Helper()
		if opts.Now.IsZero() {
			opts.Now = now
		}
		if opts.GetSigningKey == nil {
			opts.GetSigningKey = keyIs(key)
		}
		code := func() string {
			_, err := VerifySpaceToken(TokenCredential, jwt, opts)
			var te *TokenError
			if errors.As(err, &te) {
				return te.Code
			} else if err != nil {
				return err.Error()
			}
			return "ok"
		}
		without := code()
		opts.Good = good
		if with := code(); with != without {
			t.Errorf("%s, want %s as with nothing remembered", with, without)
		}
		return without
	}
	has := func(jwt string, key atcrypto.PrivateKey) bool {
		p, err := ParseSpaceToken(TokenCredential, jwt)
		if err != nil {
			t.Fatal(err)
		}
		return good.Has(p.Signature(key.PublicKey().DIDKey()))
	}

	for range 3 {
		if got := verify(jwt, VerifyTokenOpts{}); got != "ok" || !has(jwt, key) {
			t.Fatalf("%s, remembered: %v", got, has(jwt, key))
		}
	}
	unresolved := errors.New("unresolved")
	for want, opts := range map[string]VerifyTokenOpts{
		"JwtExpired":      {Now: now.Add(time.Hour)},
		"BadJwt":          {Now: now.Add(-time.Hour)},
		"BadJwtAudience":  {Aud: "did:web:another.test"},
		"BadJwtSub":       {Sub: sub + "y"},
		"BadJwtSignature": {GetSigningKey: keyIs(other)},
		"unresolved":      {GetSigningKey: func(string, bool) (string, error) { return "", unresolved }},
	} {
		if got := verify(jwt, opts); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
	if has(jwt, other) {
		t.Error("remembered for a key that it isn't signed with")
	}

	// What is refused is not remembered.
	parts := strings.Split(jwt, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sig[40] ^= 1
	for name, bad := range map[string]string{
		"one bit":       parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig),
		"another's":     token(other),
		"its signature": strings.Join(append(strings.Split(token(key), ".")[:2], parts[2]), "."),
	} {
		for range 2 {
			if got := verify(bad, VerifyTokenOpts{}); got != "BadJwtSignature" {
				t.Errorf("%s: %s", name, got)
			}
		}
		if has(bad, key) {
			t.Errorf("%s: remembered", name)
		}
	}

	// A key that changed back and forth is right each time.
	for i := range 4 {
		k, want := atcrypto.PrivateKey(key), "ok"
		if i%2 == 1 {
			k, want = other, "BadJwtSignature"
		}
		if got := verify(jwt, VerifyTokenOpts{GetSigningKey: keyIs(k)}); got != want {
			t.Errorf("time %d: %s, want %s", i, got, want)
		}
	}
}

// TestVerifyRememberedRequest: the same for the signature on a request, which
// a client may make once and send with each request.
func TestVerifyRememberedRequest(t *testing.T) {
	key, other := newP256(t), newP256(t)
	keyID := didKeyOf(t, key)
	signed := func(key atcrypto.PrivateKey, authorization, audience string) http.Header {
		h, err := CreateSpaceSigHeaders(key, authorization, audience)
		if err != nil {
			t.Fatal(err)
		}
		return hdrs(h)
	}
	good := sigmemo.New(1 << 16)
	verify := func(h http.Header, keyID string) string {
		t.Helper()
		said := func(err error) string {
			if err != nil {
				return err.Error()
			}
			return "ok"
		}
		without := said(VerifyCredentialSig(h, keyID, nil))
		if with := said(VerifyCredentialSig(h, keyID, good)); with != without {
			t.Errorf("%s, want %s as with nothing remembered", with, without)
		}
		return without
	}
	// held counts the signatures remembered.
	held := func() int { return good.Len() }

	h := signed(key, sigAuthorization, sigAudience)
	for range 3 {
		if got := verify(h, keyID); got != "ok" || held() != 1 {
			t.Fatalf("%s, %d remembered", got, held())
		}
	}
	const invalid = "invalid HTTP message signature"
	// The same signature with anything else about it changed.
	for name, c := range map[string]struct {
		change func(h http.Header)
		keyID  string
		want   string
	}{
		"another credential": {change: func(h http.Header) { h.Set("Authorization", sigAuthorization+"x") }, want: invalid},
		"another audience":   {change: func(h http.Header) { h.Set(HeaderSpaceAudience, sigAudience+"x") }, want: invalid},
		"two audiences":      {change: func(h http.Header) { h.Add(HeaderSpaceAudience, sigAudience) }, want: `missing or malformed "atproto-space-audience" field`},
		"two credentials":    {change: func(h http.Header) { h.Add("Authorization", sigAuthorization) }, want: `missing or malformed "authorization" field`},
		"another parameter":  {change: func(h http.Header) { h.Set("Signature-Input", h.Get("Signature-Input")+";created=1") }, want: invalid},
		"another tag": {change: func(h http.Header) {
			h.Set("Signature-Input", strings.Replace(h.Get("Signature-Input"), sigTag, "x", 1))
		}, want: `missing or malformed signature with tag "atproto-space-credential"`},
		"another key": {keyID: didKeyOf(t, other), want: invalid},
		"a K-256 key": {keyID: didKeyOf(t, newK256(t)), want: "signature key must be a P-256 did:key"},
		"no key":      {keyID: "did:key:nope", want: "signature key must be a P-256 did:key"},
	} {
		changed, id := h.Clone(), keyID
		if c.change != nil {
			c.change(changed)
		}
		if c.keyID != "" {
			id = c.keyID
		}
		for range 2 { // refused again: it wasn't remembered
			if got := verify(changed, id); got != c.want {
				t.Errorf("%s: %s, want %s", name, got, c.want)
			}
		}
	}

	// The same request with another signature.
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(h.Get("Signature"), sigPrefix), ":"))
	if err != nil || len(sig) != 64 {
		t.Fatal(len(sig), err)
	}
	for i := range sig {
		changed := h.Clone()
		sig[i] ^= 1
		changed.Set("Signature", sigPrefix+base64.StdEncoding.EncodeToString(sig)+":")
		sig[i] ^= 1
		if got := verify(changed, keyID); got != invalid {
			t.Errorf("byte %d changed: %s", i, got)
		}
	}
	others := h.Clone()
	others.Set("Signature", signed(other, sigAuthorization, sigAudience).Get("Signature"))
	if got := verify(others, keyID); got != invalid {
		t.Errorf("another key's signature: %s", got)
	}
	if held() != 1 {
		t.Errorf("%d remembered, want only the good one", held())
	}

	// What is good for another credential, audience or key has its own place.
	for _, c := range []struct {
		h     http.Header
		keyID string
	}{
		{signed(key, sigAuthorization+"x", sigAudience), keyID},
		{signed(key, sigAuthorization, sigAudience+"x"), keyID},
		{signed(other, sigAuthorization, sigAudience), didKeyOf(t, other)},
	} {
		before := held()
		if got := verify(c.h, c.keyID); got != "ok" || held() != before+1 {
			t.Errorf("%s, %d remembered, want %d", got, held(), before+1)
		}
	}
}
