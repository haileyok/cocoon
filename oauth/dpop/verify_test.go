package dpop

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/oauth/oautherr"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// Made, with its thumbprint, by jose, the reference's JWT library. Its
// signature has a high S, which a JWT may have.
const (
	es256kProof = "eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJkcG9wK2p3dCIsImp3ayI6eyJrdHkiOiJFQyIsIngiOiJFS3lXZlB4NUJ2U1M4ajJSR3VkNU5qelk5V3hVMmVrQmxqT0NiUS14N3dzIiwieSI6IlVZdzV4N1RIdEtUcDZGdGFUTHNBV3JpOHQ0dld3cnpjT19QSDVfRlFlMHMiLCJjcnYiOiJzZWNwMjU2azEifX0.eyJqdGkiOiJ2ZWN0b3IiLCJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9wZHMuZXhhbXBsZS5jb20vb2F1dGgvcGFyIiwiaWF0IjoxNzAwMDAwMDAwLCJub25jZSI6IngifQ.QbmvAdiKevk0sHpPYmkwaeCNdGcNBq6E3JUY6Z38-ZKKDB3tIqHJNKfytYVCqJ4ZSia_Irn-3ZdnxoitsZEZ3A"
	es256kJKT   = "dMGOdVZXiMM2B2WR0365vwGyTs6V2TaLcpFOoaXiNG0"
)

func TestVerifyES256K(t *testing.T) {
	claims, jkt, err := verifyProofJWT(es256kProof)
	if err != nil {
		t.Fatal(err)
	}
	if claims["jti"] != "vector" || jkt != es256kJKT {
		t.Errorf("claims %v, jkt %s, want %s", claims, jkt, es256kJKT)
	}

	parts := strings.Split(es256kProof, ".")
	header, err := decodeJSONPart(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	goodKey := header["jwk"].(map[string]any)
	for _, tt := range []struct {
		name string
		edit func(key map[string]any)
		// payload and signature replace the vector's when set.
		payload, signature string
		want               string
	}{
		{name: "other claims", payload: "e30", want: "signature verification failed"},
		{name: "short signature", signature: "QbmvAdiK", want: "signature verification failed"},
		{name: "wrong curve", edit: func(k map[string]any) { k["crv"] = "P-256" }},
		{name: "point off the curve", edit: func(k map[string]any) { k["y"] = k["x"] }},
		{name: "short coordinate", edit: func(k map[string]any) { k["x"] = "AA" }},
		{name: "no coordinates", edit: func(k map[string]any) { delete(k, "x"); delete(k, "y") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			key := map[string]any{}
			for k, v := range goodKey {
				key[k] = v
			}
			if tt.edit != nil {
				tt.edit(key)
			}
			payload, signature := parts[1], parts[2]
			if tt.payload != "" {
				payload = tt.payload
			}
			if tt.signature != "" {
				signature = tt.signature
			}
			_, err := verifySignature("ES256K", key, parts[0]+"."+payload, signature)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

// Whatever the server advertises for DPoP proofs, it accepts.
func TestVerifyAdvertisedAlgs(t *testing.T) {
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
	keys := map[string]crypto.Signer{
		"RS256": rsaKey, "RS384": rsaKey, "RS512": rsaKey, "PS256": rsaKey, "PS384": rsaKey, "PS512": rsaKey,
		"ES256": ec(elliptic.P256()), "ES384": ec(elliptic.P384()), "ES512": ec(elliptic.P521()),
	}
	for _, alg := range SigningAlgs {
		proof := es256kProof
		if alg != "ES256K" { // covered by the vector: the JWT library can't sign it
			pub, err := jwk.FromRaw(keys[alg].Public())
			if err != nil {
				t.Fatal(err)
			}
			tok := jwt.New(jwt.GetSigningMethod(alg))
			tok.Header["typ"], tok.Header["jwk"] = "dpop+jwt", pub
			if proof, err = tok.SignedString(keys[alg]); err != nil {
				t.Fatal(err)
			}
		}
		head, _ := base64.RawURLEncoding.DecodeString(strings.Split(proof, ".")[0])
		var header struct{ Alg string }
		if err := json.Unmarshal(head, &header); err != nil || header.Alg != alg {
			t.Fatalf("proof has alg %q, want %q", header.Alg, alg)
		}
		if _, _, err := verifyProofJWT(proof); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
	}
}

// The sizes are those the reference accepts, and so are the texts, which were
// compared with its answers to good proofs by keys of these sizes.
func TestRSAKeySizeLimits(t *testing.T) {
	const tooSmall, tooLarge = "Failed to verify DPoP proof", "Failed to verify DPoP proof: signature verification failed"
	for bits, want := range map[int]string{1024: tooSmall, 2047: tooSmall, 2048: "", 16384: "", 16385: tooLarge} {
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
			_, err = verifySignature("RS256", rsaJWK(private.N.Bytes()), "signed", base64.RawURLEncoding.EncodeToString(signature))
			checkDescription(t, err, want)
		})
	}
}

// The key is refused before any arithmetic with it: this one took seconds.
func TestHugeRSAKeyIsCheap(t *testing.T) {
	huge := bytes.Repeat([]byte{0xff}, 800_000/8)
	signature := base64.RawURLEncoding.EncodeToString(append([]byte{0x7f}, huge[1:]...))
	start := time.Now()
	_, err := verifySignature("RS256", rsaJWK(huge), "signed", signature)
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v", took)
	}
	checkDescription(t, err, "Failed to verify DPoP proof: signature verification failed")
}

func rsaJWK(n []byte) map[string]any {
	return map[string]any{"kty": "RSA", "e": "AQAB", "n": base64.RawURLEncoding.EncodeToString(n)}
}

// checkDescription checks what the client is told about err, "" for no error.
func checkDescription(t *testing.T, err error, want string) {
	t.Helper()
	var oe *oautherr.Error
	if errors.As(err, &oe); oe == nil {
		oe = &oautherr.Error{}
	}
	if (err == nil) != (want == "") || oe.Description != want {
		t.Errorf("err = %v, described as %q, want %q", err, oe.Description, want)
	}
}
