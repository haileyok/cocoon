package jws

import (
	"bytes"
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
	"time"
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

func TestVerify(t *testing.T) {
	for _, v := range joseVectors {
		t.Run(v.alg, func(t *testing.T) {
			var key map[string]any
			if err := json.Unmarshal([]byte(v.key), &key); err != nil {
				t.Fatal(err)
			}
			i := strings.LastIndex(v.jws, ".")
			signed, signature := v.jws[:i], v.jws[i+1:]
			check := func(name string, key map[string]any, signed, signature string, want error) {
				t.Helper()
				jkt, err := Verify(key, v.alg, signed, signature)
				if !errors.Is(err, want) || (err == nil) != (want == nil) {
					t.Errorf("%s: err = %v, want %v", name, err, want)
				}
				if want == nil && jkt != v.jkt {
					t.Errorf("%s: thumbprint %q, want %q", name, jkt, v.jkt)
				}
			}
			with := func(name string, value any) map[string]any {
				k := maps.Clone(key)
				k[name] = value
				return k
			}
			check("good", key, signed, signature, nil)
			// The reference looks at none of the members that don't identify the key.
			for name, value := range map[string]any{"kid": 5.0, "use": "enc", "alg": "ES512", "key_ops": "x", "x5c": "x", "foo": true} {
				check(name, with(name, value), signed, signature, nil)
			}
			check("other content", key, signed+"x", signature, ErrBadSignature)
			check("short signature", key, signed, signature[:8], ErrBadSignature)
			check("changed signature", key, signed, "AAAA"+signature[4:], ErrBadSignature)
			check("not base64", key, signed, "!!!!", ErrBadSignature)
			check("no signature", key, signed, "", ErrBadSignature)
			check("another kty", with("kty", "oct"), signed, signature, ErrUnusableKey)
			if v.alg != "PS256" {
				check("another curve", with("crv", "P-521"), signed, signature, ErrUnusableKey)
				check("short coordinate", with("x", "AAAA"), signed, signature, ErrUnusableKey)
			}
			if key["kty"] == "EC" {
				check("off the curve", with("y", key["x"]), signed, signature, ErrUnusableKey)
			}
		})
	}
}

// The reference verifies with a modulus of 2048 to 16384 bits. The lower limit is
// jose's. The upper one is OpenSSL's, which calls even a good signature bad beyond it.
func TestRSAKeySizeLimits(t *testing.T) {
	for bits, want := range map[int]error{1024: ErrUnusableKey, 2047: ErrUnusableKey, 2048: nil, 16384: nil, 16385: ErrBadSignature} {
		t.Run(strconv.Itoa(bits), func(t *testing.T) {
			t.Parallel()
			primes := 2
			if bits > 2048 {
				primes = 32 // not secure, but quick to find
			}
			private, err := rsa.GenerateMultiPrimeKey(rand.Reader, primes, bits)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte("signed"))
			signature, err := rsa.SignPKCS1v15(nil, private, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(rsaKey(private.N.Bytes()), "RS256", "signed", base64.RawURLEncoding.EncodeToString(signature)); !errors.Is(err, want) {
				t.Errorf("err = %v, want %v", err, want)
			}
		})
	}
}

// The sender chooses the key, so its size is checked before any arithmetic with it.
// This one took more than six seconds.
func TestHugeRSAKeysAreCheap(t *testing.T) {
	huge := bytes.Repeat([]byte{0xff}, 800_000/8)
	signature := base64.RawURLEncoding.EncodeToString(append([]byte{0x7f}, huge[1:]...))
	start := time.Now()
	for _, alg := range []string{"RS256", "PS256"} {
		if _, err := Verify(rsaKey(huge), alg, "signed", signature); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: %v", alg, err)
		}
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("took %s", took.Round(time.Millisecond))
	}
}

func rsaKey(n []byte) map[string]any {
	return map[string]any{"kty": "RSA", "e": "AQAB", "n": base64.RawURLEncoding.EncodeToString(n)}
}
