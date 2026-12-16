package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// atproto signing keys are secp256k1 or P-256, and the reference PDS accepts
// service auth from either, with the alg the issuer's key calls for (ES256K
// or ES256) and no other.
func TestInboundServiceAuthAlgMatchesIssuerKey(t *testing.T) {
	const lxm = "com.atproto.server.createAccount"
	k256, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	p256, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	const k256Did = "did:plc:k256k256k256k256k256k256"
	const p256Did = "did:plc:p256p256p256p256p256p256"
	cache := identity.NewMemCache(10)
	for did, pub := range map[string]atcrypto.PublicKey{k256Did: k256.PublicKey(), p256Did: p256.PublicKey()} {
		if err := cache.PutDoc(did, &identity.DidDoc{Id: did, VerificationMethods: []identity.DidDocVerificationMethod{{
			Id: did + "#atproto", Type: "Multikey", Controller: did, PublicKeyMultibase: pub.Multibase(),
		}}}); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{config: &config{Did: testDid}, passport: identity.NewPassport(&http.Client{Transport: parityStub{}}, cache)}

	claims := func(iss string) map[string]any {
		return map[string]any{"iss": iss, "aud": testDid, "lxm": lxm, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
	}
	flip := func(sig []byte) []byte {
		out := append([]byte{}, sig...)
		out[10] ^= 1
		return out
	}
	for _, tc := range []struct {
		name   string
		key    signer
		did    string
		alg    string
		mutate func([]byte) []byte
		ok     bool
	}{
		{"ES256 from P-256", p256, p256Did, "ES256", nil, true},
		{"ES256K from K-256", k256, k256Did, "ES256K", nil, true},
		{"ES256K header on P-256 signature", p256, p256Did, "ES256K", nil, false},
		{"ES256 header on K-256 signature", k256, k256Did, "ES256", nil, false},
		{"ES256 bad signature", p256, p256Did, "ES256", flip, false},
		{"ES256K bad signature", k256, k256Did, "ES256K", flip, false},
		{"P-256 signature for a K-256 issuer", p256, k256Did, "ES256", nil, false},
		{"K-256 signature for a P-256 issuer", k256, p256Did, "ES256K", nil, false},
		{"alg none", p256, p256Did, "none", nil, false},
		{"alg empty", p256, p256Did, "", nil, false},
		{"alg HS256", p256, p256Did, "HS256", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tok := signJWT(t, tc.key, tc.alg, claims(tc.did), tc.mutate)
			iss, err := s.validateServiceAuth(t.Context(), tok, lxm)
			if tc.ok && (err != nil || iss != tc.did) {
				t.Fatalf("refused: iss=%q err=%v", iss, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("accepted")
			}
		})
	}

	// The other checks still apply to ES256 tokens.
	bad := map[string]map[string]any{
		"wrong aud": {"aud": "did:web:other.test"},
		"wrong lxm": {"lxm": "com.atproto.repo.createRecord"},
		"expired":   {"exp": time.Now().Add(-time.Minute).Unix()},
		"no exp":    {"exp": nil},
	}
	for name, override := range bad {
		c := claims(p256Did)
		for k, v := range override {
			if v == nil {
				delete(c, k)
			} else {
				c[k] = v
			}
		}
		if _, err := s.validateServiceAuth(t.Context(), signJWT(t, p256, "ES256", c, nil), lxm); err == nil {
			t.Errorf("ES256 %s accepted", name)
		}
	}
}
