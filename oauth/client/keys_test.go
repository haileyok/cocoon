package client

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strconv"
	"strings"
	"testing"
)

// Made by jose, the reference's JWT library: a key, a JWS over {"a":1}, and the
// key's thumbprint.
var joseVectors = []struct{ alg, key, jws, jkt string }{
	{"ES256K", `{"kty":"EC","x":"PA_knVW9D6ZGJ3RDzmlw0v3sPp8YsAlBuF65jS7ajuE","y":"NfCCfxyj3tqCGx-SVWJu1FucZLd7rsei0_aHtoPh3ew","crv":"secp256k1","kid":"k1"}`,
		"eyJhbGciOiJFUzI1NksiLCJraWQiOiJrMSJ9.eyJhIjoxfQ.WuPCa-ht0fUnajKCJhAn1xsiBUHHqGvJ4BvkWSie-wDHvnCK_9aJFLrW7Ib-M6AgZmpyudn8v6HPytBDyx5jmw", "SY5LDYDHBu0kVUC3D6i7cwnRGBKgI5KuFktuU6CdJx4"},
	{"EdDSA", `{"kty":"OKP","crv":"Ed25519","x":"R1U2IK2VkGh4AsHsXz63pBy2vmrVDSstKDVL9Yjo-As","kid":"k1"}`,
		"eyJhbGciOiJFZERTQSIsImtpZCI6ImsxIn0.eyJhIjoxfQ.jJDUr94JZ61a-5GFqsV1lE6X0D3U-eSGV0XrFwgmgMe7eF4VM0cHckrzpbKjdo_YNbQRRSkYHLk9wJzF7KysCw", "-seapxLCf3fLQbT3Fgiq1sblcrKZ0KYOhz79uXyig9U"},
	{"ES384", `{"kty":"EC","x":"9jqwUGKF1DoMUrFtu4nE8tznSla4WWGqmAS7vE2jDSlqvjqp4zsfTtjyXzzCNReT","y":"bBtQ6NDUH85yF0geG1W7qFvMrTsAM24hfpzBPdk-Nsd7Ae_NzxYY7K-lVjl5USXy","crv":"P-384","kid":"k1"}`,
		"eyJhbGciOiJFUzM4NCIsImtpZCI6ImsxIn0.eyJhIjoxfQ.ESqpYrpDbQwSeCOnt-wMg9O4Uyos15tcjraaAhO5NXJGNryodeWyKUmB6GS0p3jkXM-i1XXqnIowg7yQigBUSiHXlo55dDdNtug5ZmkxTKlXQPoQgLZxl1SsXH5s2iXK", "J3xqPvrVV_wDi1kbL3hd-YJpVFTmH9WOgYJcK3y93cw"},
	{"PS256", `{"kty":"RSA","n":"vBmQUm3fMmUsqVSjyElAOD1FanZ8VdMD4zCcC9UJ0OVDeWDwAf3jUfFjvmFnaUg0HZ6q7oQRe1wNdeRVcjzJvpqIJOcaYkVfjT7nlmK8oRa7gBOUBEb6uyr85mf0Eus4lQTLGrsrjJGgg-AgbCPzp417KjGYYjFmYOFVzvdqptb-Ijm1MviTbIVWH4kJzoyerjOW3se6w0KE7ReKG1skvlT6Ua1rT5wx6dIMt8s1HZXNnz3IzLpRz2MBQ0S8rSn3eUaV7SxJwAJFFQyYajtdElOF_sO0_qnOKIy2U2vKKlvatLJ53iSaJhNnh1Z27FivzkqkH_RsvRDsFzdyCmX5mQ","e":"AQAB","kid":"k1"}`,
		"eyJhbGciOiJQUzI1NiIsImtpZCI6ImsxIn0.eyJhIjoxfQ.FJz8RybWmxj1fNDmbBnMkPrIBOKF3y6Cdu1uqb32dEvkyekAd5mhbonFRgNpx8ig4ifa4N3s5kyDvY9ed7LCitoKdEBhs4FWmO6mVfi_DWuTxD46grlkRJAhU3tn5LEYuygJjKxXB5f8BS87CvADps3r_JbOwNWsiKYCgsDNM-7kYpCof8X22bTioO9kH5R6OiR8lWFtWO-NTP9i_7A168wBKo7jwOiz8dtLHCPr4ZJn75Dr7rqQVf_s0UYT3GKOnvbEhVRdptR8cE4G67B7TcJyHJZpjmR1zUN7ZMBZkunTuaK4-juK2rxzLx65KTxpgwAD4AnmKh71vHoRhNi4FQ", "UgBroEat966BZ5YkV0CeYLHQa4GC1wAF_JNpUaWmiT0"},
}

func decodeKey(t *testing.T, raw string) Key {
	t.Helper()
	var k Key
	if err := json.Unmarshal([]byte(raw), &k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKeyVerify(t *testing.T) {
	kid := "k1"
	for _, v := range joseVectors {
		t.Run(v.alg, func(t *testing.T) {
			keys, err := parseJWKS([]byte(`{"keys":[` + v.key + `]}`))
			if err != nil || len(keys) != 1 {
				t.Fatalf("keys = %v, %v", keys, err)
			}
			key, err := SelectKey(keys, v.alg, &kid)
			if err != nil {
				t.Fatal(err)
			}
			i := strings.LastIndex(v.jws, ".")
			signed, signature := v.jws[:i], v.jws[i+1:]
			if jkt, err := key.Verify(v.alg, signed, signature); err != nil || jkt != v.jkt {
				t.Errorf("thumbprint %q, %v; want %q", jkt, err, v.jkt)
			}
			for name, sig := range map[string]string{"short": signature[:8], "changed": "AAAA" + signature[4:]} {
				if _, err := key.Verify(v.alg, signed, sig); !errors.Is(err, ErrBadSignature) {
					t.Errorf("%s signature: err = %v", name, err)
				}
			}
			if _, err := key.Verify(v.alg, signed+"x", signature); !errors.Is(err, ErrBadSignature) {
				t.Errorf("other content: err = %v", err)
			}
			if v.alg == "PS256" {
				return
			}
			bad := maps.Clone(key)
			bad["x"] = "AAAA"
			if _, err := bad.Verify(v.alg, signed, signature); !errors.Is(err, ErrUnusableKey) {
				t.Errorf("bad coordinate: err = %v", err)
			}
		})
	}
}

// Which keys count, and which one a header names, is as in the reference (jwk.ts
// jwkPubSchema, and jose's LocalJWKSet).
func TestSelectKey(t *testing.T) {
	const ec = `"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"`
	const good = `{` + ec + `,"kid":"k1"}`
	for _, tt := range []struct {
		name, keys string
		want       error
	}{
		{"plain", good, nil},
		{"unknown kty beside it", `{"kty":"FOO","kid":"z"},` + good, nil},
		{"post-quantum key beside it", `{"kty":"AKP","alg":"ML-DSA-44","kid":"z","pub":"AAAA"},` + good, nil},
		{"junk beside it", `1,null,"x",{},[],` + good, nil},
		{"same kid, other alg", `{"kty":"EC","crv":"P-384","x":"AA","y":"AA","kid":"k1"},` + good, nil},
		{"use sig, key_ops verify", `{` + ec + `,"kid":"k1","use":"sig","key_ops":["verify"]}`, nil},
		{"revoked, well-formed", `{` + ec + `,"kid":"k1","revoked":{"revoked_at":1700000000,"reason":"superseded"}}`, nil},
		{"exp passed", `{` + ec + `,"kid":"k1","exp":1}`, nil},

		{"revoked, malformed", `{` + ec + `,"kid":"k1","revoked":true}`, ErrNoKey},
		{"unknown kty only", `{"kty":"FOO","kid":"k1"}`, ErrNoKey},
		{"none", ``, ErrNoKey},
		{"no kid", `{` + ec + `}`, ErrNoKey},
		{"other kid", `{` + ec + `,"kid":"k2"}`, ErrNoKey},
		{"use enc", `{` + ec + `,"kid":"k1","use":"enc"}`, ErrNoKey},
		{"other alg", `{` + ec + `,"kid":"k1","alg":"ES384"}`, ErrNoKey},
		{"alg of another kty", `{` + ec + `,"kid":"k1","alg":"RS256"}`, ErrNoKey},
		{"key_ops encrypt", `{` + ec + `,"kid":"k1","key_ops":["encrypt"]}`, ErrNoKey},
		{"key_ops sign", `{` + ec + `,"kid":"k1","key_ops":["sign"]}`, ErrNoKey},
		{"key_ops empty", `{` + ec + `,"kid":"k1","key_ops":[]}`, ErrNoKey},
		{"key_ops repeated", `{` + ec + `,"kid":"k1","key_ops":["verify","verify"]}`, ErrNoKey},
		{"key_ops against use", `{` + ec + `,"kid":"k1","use":"sig","key_ops":["verify","encrypt"]}`, ErrNoKey},
		{"private", `{` + ec + `,"kid":"k1","d":"AAAA"}`, ErrNoKey},
		{"private, null", `{` + ec + `,"kid":"k1","d":null}`, ErrNoKey},
		{"no y", `{"kty":"EC","crv":"P-256","x":"AA","kid":"k1"}`, ErrNoKey},
		{"symmetric", `{"kty":"oct","k":"AAAA","kid":"k1"}`, ErrNoKey},
		{"two that match", good + `,` + good, ErrManyKeys},
	} {
		t.Run(tt.name, func(t *testing.T) {
			keys, err := parseJWKS([]byte(`{"keys":[` + tt.keys + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			kid := "k1"
			if key, err := SelectKey(keys, "ES256", &kid); !errors.Is(err, tt.want) {
				t.Errorf("key %v, err = %v, want %v", key, err, tt.want)
			}
		})
	}

	keys, _ := parseJWKS([]byte(`{"keys":[` + good + `]}`))
	if _, err := SelectKey(keys, "ES256", nil); err != nil {
		t.Errorf("no kid in the header: %v", err)
	}
	for _, alg := range []string{"", "none", "HS256"} {
		if _, err := SelectKey(keys, alg, nil); !errors.Is(err, ErrKeySetAlg) {
			t.Errorf("alg %q: err = %v", alg, err)
		}
	}
}

// Keys are cached by where they are, so that a client that moves them is not
// held to the old ones.
func TestKeysFollowJWKSURI(t *testing.T) {
	site := map[string]document{
		"/client-metadata.json": {contentType: "application/json", body: confidentialClient},
		"/jwks.json":            {contentType: "application/json", body: oneKey},
		"/new.json":             {contentType: "application/json", body: strings.Replace(oneKey, "k1", "k2", 1)},
	}
	m, requests := testManager(site)
	get := func() any {
		t.Helper()
		c, err := m.GetClient(t.Context(), testClientID)
		if err != nil {
			t.Fatal(err)
		}
		return c.Keys[0]["kid"]
	}
	if kid := get(); kid != "k1" || get() != "k1" {
		t.Errorf("kid = %v", kid)
	}
	if n := len(*requests); n != 2 {
		t.Errorf("%d requests, want the second lookup cached", n)
	}
	site["/client-metadata.json"] = document{contentType: "application/json", body: strings.Replace(confidentialClient, "/jwks.json", "/new.json", 1)}
	m.metadataCache.Purge()
	if kid := get(); kid != "k2" {
		t.Errorf("kid = %v after jwks_uri changed, want k2", kid)
	}
}

// The reference verifies with a modulus of up to 16384 bits, which is OpenSSL's
// limit, and calls the signature bad beyond that, even a good one.
func TestRSAKeySizeLimit(t *testing.T) {
	for bits, want := range map[int]error{16384: nil, 16385: ErrBadSignature} {
		t.Run(strconv.Itoa(bits), func(t *testing.T) {
			t.Parallel()
			// Many small primes: not secure, but quick to find.
			private, err := rsa.GenerateMultiPrimeKey(rand.Reader, 32, bits)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte("signed"))
			signature, err := rsa.SignPKCS1v15(nil, private, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			key := Key{"kty": "RSA", "e": "AQAB", "n": base64.RawURLEncoding.EncodeToString(private.N.Bytes())}
			if _, err := key.Verify("RS256", "signed", base64.RawURLEncoding.EncodeToString(signature)); !errors.Is(err, want) {
				t.Errorf("err = %v, want %v", err, want)
			}
		})
	}
}
