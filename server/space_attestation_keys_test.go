package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
)

// Which key an attestation is checked against, and what else it must satisfy,
// following jose's createLocalJWKSet and the reference's jwksPubSchema and
// oauthClientMetadataSchema.

// testJWK returns a key's JWK as a map, public unless private is set, with
// members added, or removed if nil.
func testJWK(t *testing.T, key any, private bool, members map[string]any) map[string]any {
	t.Helper()
	k, err := jwk.FromRaw(key)
	if err != nil {
		t.Fatal(err)
	}
	if !private && k.KeyType() != jwa.OctetSeq {
		if k, err = k.PublicKey(); err != nil {
			t.Fatal(err)
		}
	}
	b, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	for name, v := range members {
		if v == nil {
			delete(out, name)
		} else {
			out[name] = v
		}
	}
	return out
}

func TestSpaceAttestationKeySelection(t *testing.T) {
	a := newAttestNet(t)
	newEC := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	ec, other := newEC(), newEC()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	shortRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	jwks := func(keys ...map[string]any) []map[string]any { return keys }
	kid := func(id string, more ...any) map[string]any {
		m := map[string]any{"kid": id}
		for i := 0; i < len(more); i += 2 {
			m[more[i].(string)] = more[i+1]
		}
		return m
	}
	pub := func(m map[string]any) map[string]any { return testJWK(t, ec, false, m) }
	now := time.Now().Unix()

	for _, tc := range []struct {
		name string
		keys []map[string]any
		// The attestation: signed by key (ec if nil) with alg (ES256 if empty),
		// and naming kid, unless it is empty.
		key    any
		alg    jwa.SignatureAlgorithm
		kid    string
		claims map[string]any
		meta   map[string]any
		ok     bool
	}{
		{name: "the named key", keys: jwks(pub(kid("k1"))), kid: "k1", ok: true},
		{name: "one key and none named", keys: jwks(pub(kid("k1"))), ok: true},
		{name: "two keys and none named", keys: jwks(pub(kid("k1")), testJWK(t, other, false, kid("k2")))},
		{name: "two keys with one name", keys: jwks(pub(kid("k1")), testJWK(t, other, false, kid("k1"))), kid: "k1"},
		{name: "two keys, one of them of another type", keys: jwks(pub(kid("k1")), testJWK(t, rsaKey, false, kid("k2"))), ok: true},
		{name: "a key the client gives no kid", keys: jwks(pub(nil))},
		{name: "an unusable key beside the named one", keys: jwks(map[string]any{"kty": "AKP", "kid": "x"}, pub(kid("k1"))), kid: "k1", ok: true},
		{name: "RS256", keys: jwks(testJWK(t, rsaKey, false, kid("k1"))), key: rsaKey, alg: jwa.RS256, kid: "k1", ok: true},
		{name: "a short RSA key", keys: jwks(testJWK(t, shortRSA, false, kid("k1"))), key: shortRSA, alg: jwa.RS256, kid: "k1"},
		{name: "a published symmetric key", keys: jwks(testJWK(t, secret, false, kid("k1"))), key: secret, alg: jwa.HS256, kid: "k1"},
		{name: "a published private key", keys: jwks(testJWK(t, ec, true, kid("k1"))), kid: "k1"},
		{name: "a key for encryption", keys: jwks(pub(kid("k1", "use", "enc"))), kid: "k1"},
		{name: "a key for signatures", keys: jwks(pub(kid("k1", "use", "sig", "alg", "ES256"))), kid: "k1", ok: true},
		{name: "a key that can't verify", keys: jwks(pub(kid("k1", "key_ops", []string{"encrypt"}))), kid: "k1"},
		{name: "a key for another alg", keys: jwks(pub(kid("k1", "alg", "ES384"))), kid: "k1"},

		{name: "several audiences", keys: jwks(pub(kid("k1"))), claims: map[string]any{"aud": []string{"did:web:else.example", a.hostAud()}}, ok: true},
		{name: "several audiences but not this one", keys: jwks(pub(kid("k1"))), claims: map[string]any{"aud": []string{"did:web:else.example"}}},
		{name: "not valid yet", keys: jwks(pub(kid("k1"))), claims: map[string]any{"nbf": now + 60}},
		{name: "already valid", keys: jwks(pub(kid("k1"))), claims: map[string]any{"nbf": now - 60}, ok: true},

		{name: "metadata without redirect_uris", keys: jwks(pub(kid("k1"))), meta: map[string]any{"redirect_uris": nil}},
		{name: "metadata with an unusable redirect URI", keys: jwks(pub(kid("k1"))), meta: map[string]any{"redirect_uris": []string{"http://app.example/cb"}}},
		{name: "metadata with a field of the wrong type", keys: jwks(pub(kid("k1"))), meta: map[string]any{"grant_types": "authorization_code"}},
		{name: "metadata of an app that is not an OAuth client of atproto", keys: jwks(pub(kid("k1"))),
			meta: map[string]any{"scope": nil, "dpop_bound_access_tokens": nil, "token_endpoint_auth_method": "none"}, ok: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientID, _ := attestRoutesApp(t, func(base string) map[string]any {
				md := attestClientMetadata(base+"/client-metadata.json", map[string]any{"jwks": map[string]any{"keys": tc.keys}})
				for k, v := range tc.meta {
					if v == nil {
						delete(md, k)
					} else {
						md[k] = v
					}
				}
				return map[string]any{"/client-metadata.json": md}
			})
			claims := map[string]any{"iss": clientID, "sub": clientID, "aud": a.hostAud(), "iat": now, "exp": now + 60, "jti": uuid.NewString()}
			for k, v := range tc.claims {
				claims[k] = v
			}
			payload, _ := json.Marshal(claims)
			hdrs := jws.NewHeaders()
			_ = hdrs.Set(jws.TypeKey, "atproto-client-attestation+jwt")
			if tc.kid != "" {
				_ = hdrs.Set(jws.KeyIDKey, tc.kid)
			}
			if tc.key == nil {
				tc.key = ec
			}
			if tc.alg == "" {
				tc.alg = jwa.ES256
			}
			attestation, err := jws.Sign(payload, jws.WithKey(tc.alg, tc.key, jws.WithProtectedHeaders(hdrs)))
			if err != nil {
				t.Fatal(err)
			}
			res := a.attestExchange(t, a.attestSpace(t, clientID), string(attestation))
			if tc.ok {
				mustOK(t, res)
				return
			}
			attestRejected(t, res, "")
		})
	}
}

// A client_id and a jwks_uri name the document itself: a redirect would let
// whoever it leads to choose the app's keys.
func TestSpaceAttestationRefusesRedirects(t *testing.T) {
	a := newAttestNet(t)
	for _, moved := range []string{"/client-metadata.json", "/jwks.json"} {
		t.Run(moved, func(t *testing.T) {
			key, err := a.app.key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case moved:
					http.Redirect(w, r, "/elsewhere"+moved, http.StatusFound)
				case "/client-metadata.json", "/elsewhere/client-metadata.json":
					_ = json.NewEncoder(w).Encode(attestClientMetadata(srv.URL+"/client-metadata.json", map[string]any{"jwks_uri": srv.URL + "/jwks.json"}))
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{key}})
				}
			}))
			t.Cleanup(srv.Close)
			clientID := srv.URL + "/client-metadata.json"
			res := a.attestExchange(t, a.attestSpace(t, clientID), a.app.attest(t, a.hostAud(), attestOpts{iss: clientID}))
			attestRejected(t, res, "Could not resolve client")
		})
	}
}

// An app's documents are fetched once and then kept for a while, so a syncer
// that renews its credentials doesn't make the space host refetch them each
// time. A failed fetch is not kept.
func TestSpaceAttestationCachesClientDocuments(t *testing.T) {
	a := newAttestNet(t)
	key, err := a.app.key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	var down atomic.Bool
	var metadata, jwks atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case down.Load():
			http.Error(w, "down", http.StatusServiceUnavailable)
		case r.URL.Path == "/jwks.json":
			jwks.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{key}})
		default:
			metadata.Add(1)
			_ = json.NewEncoder(w).Encode(attestClientMetadata(srv.URL+"/client-metadata.json", map[string]any{"jwks_uri": srv.URL + "/jwks.json"}))
		}
	}))
	t.Cleanup(srv.Close)
	clientID := srv.URL + "/client-metadata.json"
	sp := a.attestSpace(t, clientID)
	exchange := func() xres {
		return a.attestExchange(t, sp, a.app.attest(t, a.hostAud(), attestOpts{iss: clientID}))
	}

	down.Store(true)
	attestRejected(t, exchange(), "Could not resolve client metadata")
	down.Store(false)
	for range 3 {
		mustOK(t, exchange())
	}
	if m, k := metadata.Load(), jwks.Load(); m != 1 || k != 1 {
		t.Errorf("fetched the metadata %d times and the JWKS %d times, want once each", m, k)
	}
	down.Store(true)
	mustOK(t, exchange())
}
