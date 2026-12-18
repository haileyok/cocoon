package space

import (
	"encoding/base64"
	"errors"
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
