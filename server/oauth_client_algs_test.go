package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"gitlab.com/yawning/secp256k1-voi/secec"
)

// A client signs its assertions with whatever it has a key for. We advertise
// these algorithms, and the reference takes them, and EdDSA.
func TestClientAssertionAlgorithms(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec := func(c elliptic.Curve) crypto.Signer {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k256, err := secec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]crypto.Signer{
		"RS256": rsaKey, "RS384": rsaKey, "RS512": rsaKey, "PS256": rsaKey, "PS384": rsaKey, "PS512": rsaKey,
		"ES256": ec(elliptic.P256()), "ES384": ec(elliptic.P384()), "ES512": ec(elliptic.P521()), "EdDSA": edKey,
	}

	for _, alg := range append([]string{"EdDSA"}, provider.ClientAssertionAlgs...) {
		t.Run(alg, func(t *testing.T) {
			var published map[string]any
			if alg == "ES256K" {
				point := k256.PublicKey().Bytes() // 0x04, x, y
				published = map[string]any{
					"kty": "EC", "crv": "secp256k1",
					"x": base64.RawURLEncoding.EncodeToString(point[1:33]), "y": base64.RawURLEncoding.EncodeToString(point[33:]),
				}
			} else {
				pub, err := jwk.FromRaw(keys[alg].Public())
				if err != nil {
					t.Fatal(err)
				}
				b, _ := json.Marshal(pub)
				_ = json.Unmarshal(b, &published)
			}
			published["kid"], published["alg"], published["use"] = "k1", alg, "sig"
			jwks, _ := json.Marshal(map[string]any{"keys": []any{published}})

			var origin string
			origin = serveClientDocs(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"client_id":"%[1]s/c.json","redirect_uris":["%[1]s/cb"],"scope":"atproto","token_endpoint_auth_method":"private_key_jwt",
					"token_endpoint_auth_signing_alg":%[2]q,"dpop_bound_access_tokens":true,"jwks":%[3]s}`, origin, alg, jwks)
			}))
			clientID := origin + "/c.json"

			token := &jwt.Token{Header: map[string]any{"alg": alg, "kid": "k1"}, Claims: jwt.MapClaims{
				"iss": clientID, "sub": clientID, "aud": "https://" + testHostname, "jti": helpers.RandomVarchar(20), "iat": time.Now().Unix(),
			}}
			var assertion string
			if alg == "ES256K" {
				signed, err := token.SigningString()
				if err != nil {
					t.Fatal(err)
				}
				r, s := signES256K(t, k256.Bytes(), signed)
				assertion = withSig(signed, r, s)
			} else {
				token.Method = jwt.GetSigningMethod(alg)
				if assertion, err = token.SignedString(keys[alg]); err != nil {
					t.Fatal(err)
				}
			}

			form, _ := url.ParseQuery(parForm(origin + "/cb"))
			form.Set("client_id", clientID)
			form.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
			form.Set("client_assertion", assertion)
			if rec := postOauthForm(t, s, "/oauth/par", form); rec.Code != http.StatusCreated {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
		})
	}
}
