package server

// Differential test: validateServiceAuth against the indigo-identity version
// it replaced (identity.ParseIdentity for the signing key). Only the key
// lookup changed; this runs both over a token-by-document corpus and
// requires the same accept/reject decisions and issuer.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	// iat and nbf are left out on both sides: cocoon no longer checks them,
	// as the reference doesn't. exp is still checked, by the shared
	// validateServiceAuthClaims.
	parsedToken, err := (&jwt.Parser{SkipClaimsValidation: true}).ParseWithClaims(token, jwt.MapClaims{}, func(token *jwt.Token) (interface{}, error) {
		// The registered ES256K method now refuses non-secp256k1 keys; the
		// legacy verifier took ES256K for either curve, so model it here.
		if token.Method.Alg() == "ES256K" {
			token.Method = legacyAnyCurveES256K{}
		}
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
	if err := validateServiceAuthClaims(claims, nsid); err != nil {
		return "", err
	}
	if claims["aud"] != s.config.Did {
		return "", errors.New("for another service")
	}
	return claims["iss"].(string), nil
}

// legacyAnyCurveES256K is the ES256K verifier as it was before it was limited
// to secp256k1 keys: it verified with whatever atcrypto key it was given.
type legacyAnyCurveES256K struct{}

func (legacyAnyCurveES256K) Alg() string { return "ES256K" }

func (legacyAnyCurveES256K) Verify(signingString, signature string, key interface{}) error {
	sig, err := jwt.DecodeSegment(signature)
	if err != nil {
		return err
	}
	pub, ok := key.(atcrypto.PublicKey)
	if !ok {
		return fmt.Errorf("unsupported service-auth key type %T", key)
	}
	return pub.HashAndVerifyLenient([]byte(signingString), sig)
}

func (legacyAnyCurveES256K) Sign(string, interface{}) (string, error) {
	return "", fmt.Errorf("unimplemented")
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
	// The alg the issuer's key calls for, and the other curve's. validateServiceAuth
	// now pins the alg to the key's curve, as the reference PDS does, where the
	// legacy verifier took ES256K for either curve and ES256 for neither; so the
	// legacy side is given ES256K where cocoon is given the key's own alg, and
	// the other curve's alg, which cocoon must refuse, is not compared.
	const native, foreign = "native", "foreign"
	tokens := []tokenVariant{
		{"valid", native, base, nil},
		{"high-S", native, base, highS},
		{"bad signature", native, base, func(*big.Int) func([]byte) []byte { return flip }},
		{"truncated signature", native, base, func(*big.Int) func([]byte) []byte { return func(b []byte) []byte { return b[:63] } }},
		{"alg of the other curve", foreign, base, nil},
		{"alg none", "none", base, nil},
		{"alg HS256", "HS256", base, nil},
		{"no iat", native, with("iat", nil), nil},
		{"old iat", native, with("iat", now.Add(-24*time.Hour).Unix()), nil},
		{"future iat", native, with("iat", now.Add(time.Hour).Unix()), nil},
		{"long exp", native, with("exp", now.Add(24*time.Hour).Unix()), nil},
		{"expired", native, with("exp", now.Add(-time.Minute).Unix()), nil},
		{"no exp", native, with("exp", nil), nil},
		{"string exp", native, with("exp", "soon"), nil},
		{"nbf future", native, with("nbf", now.Add(time.Hour).Unix()), nil},
		{"wrong aud", native, with("aud", "did:web:other.test"), nil},
		{"no aud", native, with("aud", nil), nil},
		{"wrong lxm", native, with("lxm", "com.atproto.repo.createRecord"), nil},
		{"no lxm", native, with("lxm", nil), nil},
		{"no iss", native, with("iss", nil), nil},
		{"numeric iss", native, with("iss", 5), nil},
	}

	accepted, rejected := 0, 0
	acceptedNames := map[string]bool{}
	for _, issKind := range []string{"did:plc:", "did:web:"} {
		keyAlg := []string{"ES256K", "ES256"}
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
					alg, legacyAlg := tv.alg, tv.alg
					switch tv.alg {
					case native:
						alg, legacyAlg = keyAlg[ki], "ES256K"
					case foreign:
						alg, legacyAlg = keyAlg[1-ki], ""
					}
					claims := tv.claims(did)
					// An issuer with no document at all.
					unknownClaims := tv.claims("did:plc:zzzzzzzzzzzzzzzzzzzzzzzz")
					token, unknown := signJWT(t, key, alg, claims, mutate), signJWT(t, key, alg, unknownClaims, mutate)
					legacyToken, legacyUnknown := signJWT(t, key, legacyAlg, claims, mutate), signJWT(t, key, legacyAlg, unknownClaims, mutate)
					for i, tok := range []string{token, unknown, " " + token + "\n"} {
						name := fmt.Sprintf("%s/%T/%s/%s", issKind, key, d.name, tv.name)
						ciss, cerr := s.validateServiceAuth(t.Context(), tok, lxm)
						iiss, ierr := ciss, cerr
						if legacyAlg != "" {
							iiss, ierr = s.legacyValidateServiceAuth(t.Context(), []string{legacyToken, legacyUnknown, " " + legacyToken + "\n"}[i], lxm)
						}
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
	// signing key, and cocoon's verifier, like the reference, neither requires
	// nor checks iat or nbf and does not require a short lifetime (atmos's
	// serviceauth.VerifyToken would refuse "no iat", "old iat" and "long exp").
	want := map[string]bool{}
	for _, issKind := range []string{"did:plc:", "did:web:"} {
		for _, key := range []string{"*crypto.K256PrivateKey", "*crypto.P256PrivateKey"} {
			for _, d := range []string{"multikey", "relative id", "foreign prefix id", "legacy", "foreign controller first"} {
				for _, tv := range []string{"valid", "high-S", "no iat", "old iat", "future iat", "nbf future", "long exp"} {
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
