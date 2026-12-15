package server

// Differential test: validateServiceAuth against the indigo-identity version
// it replaced (identity.ParseIdentity for the signing key). Only the key
// lookup changed; this runs both over a token-by-document corpus and
// requires the same accept/reject decisions and issuer.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	indigoid "github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/identity"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/mr-tron/base58"
	secp256k1secec "gitlab.com/yawning/secp256k1-voi/secec"
)

// legacyValidateServiceAuth is validateServiceAuth before Step 7.
func (s *Server) legacyValidateServiceAuth(ctx context.Context, rawToken string, nsid string) (string, error) {
	token := strings.TrimSpace(rawToken)
	parsedToken, err := jwt.ParseWithClaims(token, jwt.MapClaims{}, func(token *jwt.Token) (interface{}, error) {
		iss, ok := token.Claims.(jwt.MapClaims)["iss"].(string)
		if !ok {
			return nil, fmt.Errorf("missing iss")
		}
		did := atmos.DID(iss)
		didDoc, err := s.passport.FetchDoc(ctx, did.String())
		if err != nil {
			return nil, fmt.Errorf("unable to resolve did %s: %s", did, err)
		}
		verificationMethods := make([]indigoid.DocVerificationMethod, len(didDoc.VerificationMethods))
		for i, vm := range didDoc.VerificationMethods {
			verificationMethods[i] = indigoid.DocVerificationMethod{ID: vm.Id, Type: vm.Type, PublicKeyMultibase: vm.PublicKeyMultibase, Controller: vm.Controller}
		}
		services := make([]indigoid.DocService, len(didDoc.Service))
		for i, svc := range didDoc.Service {
			services[i] = indigoid.DocService{ID: svc.Id, Type: svc.Type, ServiceEndpoint: svc.ServiceEndpoint}
		}
		parsedIdentity := indigoid.ParseIdentity(&indigoid.DIDDocument{
			DID: syntax.DID(did), AlsoKnownAs: didDoc.AlsoKnownAs, VerificationMethod: verificationMethods, Service: services,
		})
		key, err := parsedIdentity.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("signing key not found for did %s: %s", did, err)
		}
		pub, err := atcrypto.ParsePublicDIDKey(key.DIDKey())
		if err != nil {
			return nil, fmt.Errorf("signing key for did %s: %s", did, err)
		}
		return pub, nil
	})
	if err != nil {
		return "", fmt.Errorf("invalid token: %s", err)
	}
	claims := parsedToken.Claims.(jwt.MapClaims)
	if err := validateServiceAuthClaims(claims, s.config.Did, nsid); err != nil {
		return "", err
	}
	return claims["iss"].(string), nil
}

type signer interface {
	HashAndSign([]byte) ([]byte, error)
	PublicKey() atcrypto.PublicKey
}

func signJWT(t *testing.T, key signer, alg string, claims map[string]any, mutate func([]byte) []byte) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig, err := key.HashAndSign([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		sig = mutate(sig)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

type parityStub struct{}

func (parityStub) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}, Request: req}, nil
}

func TestServiceAuthMatchesIndigoIdentity(t *testing.T) {
	const lxm = "com.atproto.server.createAccount"
	k256, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	p256, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	other, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	p256N, _ := new(big.Int).SetString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

	uncompressed := func(pub atcrypto.PublicKey) string {
		switch k := pub.(type) {
		case *atcrypto.P256PublicKey:
			return "z" + base58.Encode(k.UncompressedBytes())
		default:
			p, err := secp256k1secec.NewPublicKey(pub.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			return "z" + base58.Encode(p.Point().UncompressedBytes())
		}
	}
	type docVariant struct {
		name    string
		methods func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod
	}
	vm := func(id, typ, controller, mb string) identity.DidDocVerificationMethod {
		return identity.DidDocVerificationMethod{Id: id, Type: typ, Controller: controller, PublicKeyMultibase: mb}
	}
	legacyType := func(pub atcrypto.PublicKey) string {
		if _, ok := pub.(*atcrypto.P256PublicKey); ok {
			return "EcdsaSecp256r1VerificationKey2019"
		}
		return "EcdsaSecp256k1VerificationKey2019"
	}
	docs := []docVariant{
		{"multikey", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			return []identity.DidDocVerificationMethod{vm(did+"#atproto", "Multikey", did, pub.Multibase())}
		}},
		{"relative id", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			return []identity.DidDocVerificationMethod{vm("#atproto", "Multikey", did, pub.Multibase())}
		}},
		{"foreign prefix id", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			return []identity.DidDocVerificationMethod{vm("elsewhere#atproto", "Multikey", did, pub.Multibase())}
		}},
		{"legacy", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			return []identity.DidDocVerificationMethod{vm(did+"#atproto", legacyType(pub), did, uncompressed(pub))}
		}},
		{"legacy wrong curve", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			typ := "EcdsaSecp256k1VerificationKey2019"
			if legacyType(pub) == typ {
				typ = "EcdsaSecp256r1VerificationKey2019"
			}
			return []identity.DidDocVerificationMethod{vm(did+"#atproto", typ, did, uncompressed(pub))}
		}},
		{"controller mismatch", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			return []identity.DidDocVerificationMethod{vm(did+"#atproto", "Multikey", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", pub.Multibase())}
		}},
		{"foreign controller first", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			return []identity.DidDocVerificationMethod{
				vm(did+"#atproto", "Multikey", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", other.PublicKey().Multibase()),
				vm(did+"#atproto", "Multikey", did, pub.Multibase()),
			}
		}},
		{"wrong key first", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			return []identity.DidDocVerificationMethod{
				vm("#atproto", "Multikey", did, other.PublicKey().Multibase()),
				vm(did+"#atproto", "Multikey", did, pub.Multibase()),
			}
		}},
		{"broken key first", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			return []identity.DidDocVerificationMethod{
				vm("#atproto", "Multikey", did, "zbroken"),
				vm(did+"#atproto", "Multikey", did, pub.Multibase()),
			}
		}},
		{"other fragment", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			return []identity.DidDocVerificationMethod{vm(did+"#atproto_label", "Multikey", did, pub.Multibase())}
		}},
		{"no fragment", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			return []identity.DidDocVerificationMethod{vm("atproto", "Multikey", did, pub.Multibase())}
		}},
		{"unsupported type", func(did string, pub atcrypto.PublicKey) []identity.DidDocVerificationMethod {
			return []identity.DidDocVerificationMethod{vm(did+"#atproto", "JsonWebKey2020", did, pub.Multibase())}
		}},
		{"no methods", func(string, atcrypto.PublicKey) []identity.DidDocVerificationMethod { return nil }},
	}

	highS := func(n *big.Int) func([]byte) []byte {
		return func(sig []byte) []byte {
			out := append([]byte{}, sig...)
			new(big.Int).Sub(n, new(big.Int).SetBytes(sig[32:])).FillBytes(out[32:])
			return out
		}
	}
	flip := func(sig []byte) []byte {
		out := append([]byte{}, sig...)
		out[10] ^= 1
		return out
	}
	now := time.Now()
	type tokenVariant struct {
		name   string
		alg    string
		claims func(iss string) map[string]any
		mutate func(n *big.Int) func([]byte) []byte
	}
	base := func(iss string) map[string]any {
		return map[string]any{"iss": iss, "aud": testDid, "lxm": lxm, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
	}
	with := func(k string, v any) func(string) map[string]any {
		return func(iss string) map[string]any {
			c := base(iss)
			if v == nil {
				delete(c, k)
			} else {
				c[k] = v
			}
			return c
		}
	}
	tokens := []tokenVariant{
		{"valid", "ES256K", base, nil},
		{"high-S", "ES256K", base, highS},
		{"bad signature", "ES256K", base, func(*big.Int) func([]byte) []byte { return flip }},
		{"truncated signature", "ES256K", base, func(*big.Int) func([]byte) []byte { return func(b []byte) []byte { return b[:63] } }},
		{"alg ES256", "ES256", base, nil},
		{"alg none", "none", base, nil},
		{"alg HS256", "HS256", base, nil},
		{"no iat", "ES256K", with("iat", nil), nil},
		{"old iat", "ES256K", with("iat", now.Add(-24*time.Hour).Unix()), nil},
		{"future iat", "ES256K", with("iat", now.Add(time.Hour).Unix()), nil},
		{"long exp", "ES256K", with("exp", now.Add(24*time.Hour).Unix()), nil},
		{"expired", "ES256K", with("exp", now.Add(-time.Minute).Unix()), nil},
		{"no exp", "ES256K", with("exp", nil), nil},
		{"string exp", "ES256K", with("exp", "soon"), nil},
		{"nbf future", "ES256K", with("nbf", now.Add(time.Hour).Unix()), nil},
		{"wrong aud", "ES256K", with("aud", "did:web:other.test"), nil},
		{"no aud", "ES256K", with("aud", nil), nil},
		{"wrong lxm", "ES256K", with("lxm", "com.atproto.repo.createRecord"), nil},
		{"no lxm", "ES256K", with("lxm", nil), nil},
		{"no iss", "ES256K", with("iss", nil), nil},
		{"numeric iss", "ES256K", with("iss", 5), nil},
	}

	accepted, rejected := 0, 0
	acceptedNames := map[string]bool{}
	for _, issKind := range []string{"did:plc:", "did:web:"} {
		for ki, key := range []signer{k256, p256} {
			n := k256N
			if ki == 1 {
				n = p256N
			}
			for _, d := range docs {
				did := issKind + "ewvi7nxzyoun6zhxrhs64oiz"
				if issKind == "did:web:" {
					did = "did:web:issuer.example.com"
				}
				cache := identity.NewMemCache(10)
				if err := cache.PutDoc(did, &identity.DidDoc{Id: did, VerificationMethods: d.methods(did, key.PublicKey())}); err != nil {
					t.Fatal(err)
				}
				s := &Server{config: &config{Did: testDid}, passport: identity.NewPassport(&http.Client{Transport: parityStub{}}, cache)}
				for _, tv := range tokens {
					var mutate func([]byte) []byte
					if tv.mutate != nil {
						mutate = tv.mutate(n)
					}
					claims := tv.claims(did)
					token := signJWT(t, key, tv.alg, claims, mutate)
					// An issuer with no document at all.
					unknown := signJWT(t, key, tv.alg, tv.claims("did:plc:zzzzzzzzzzzzzzzzzzzzzzzz"), mutate)
					for _, tok := range []string{token, unknown, " " + token + "\n"} {
						name := fmt.Sprintf("%s/%T/%s/%s", issKind, key, d.name, tv.name)
						ciss, cerr := s.validateServiceAuth(t.Context(), tok, lxm)
						iiss, ierr := s.legacyValidateServiceAuth(t.Context(), tok, lxm)
						if (cerr == nil) != (ierr == nil) || ciss != iiss {
							t.Errorf("%s: cocoon %q/%v, legacy %q/%v", name, ciss, cerr, iiss, ierr)
						}
						if cerr == nil {
							acceptedNames[name] = true
							accepted++
						} else {
							rejected++
						}
					}
				}
			}
		}
	}
	t.Logf("%d accepted, %d rejected by both", accepted, rejected)
	// Controls on the shared decisions: exactly these documents yield the
	// signing key, and cocoon's verifier requires neither iat nor a short
	// lifetime (atmos's serviceauth.VerifyToken would refuse "no iat",
	// "old iat" and "long exp").
	want := map[string]bool{}
	for _, issKind := range []string{"did:plc:", "did:web:"} {
		for _, key := range []string{"*crypto.K256PrivateKey", "*crypto.P256PrivateKey"} {
			for _, d := range []string{"multikey", "relative id", "foreign prefix id", "legacy", "foreign controller first"} {
				for _, tv := range []string{"valid", "high-S", "no iat", "old iat", "long exp"} {
					want[issKind+"/"+key+"/"+d+"/"+tv] = true
				}
			}
		}
	}
	for name := range want {
		if !acceptedNames[name] {
			t.Errorf("%s was refused", name)
		}
	}
	for name := range acceptedNames {
		if !want[name] {
			t.Errorf("%s was accepted", name)
		}
	}
}
