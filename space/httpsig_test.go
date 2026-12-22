package space

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	atcrypto "github.com/jcalabro/atmos/crypto"
)

// Ported from packages/space/src/http-signature.test.ts.

const (
	sigAuthorization = "Atproto-Space-Credential credential"
	sigAudience      = "did:example:repo"
	sigPrefix        = "sig=:"
)

func hdrs(m map[string]string) http.Header {
	h := http.Header{}
	for k, v := range m {
		h.Set(k, v)
	}
	return h
}

func expectSigErr(t *testing.T, err error, contains string) {
	t.Helper()
	var se *SignatureError
	if !errors.As(err, &se) {
		t.Fatalf("not a SignatureError: %v", err)
	}
	if contains != "" && !strings.Contains(err.Error(), contains) {
		t.Fatalf("error %q does not contain %q", err, contains)
	}
}

func TestHTTPSignatures(t *testing.T) {
	key := newP256(t)
	keyID := didKeyOf(t, key)
	signed := func() http.Header {
		h, err := CreateSpaceSigHeaders(key, sigAuthorization, sigAudience)
		if err != nil {
			t.Fatal(err)
		}
		return hdrs(h)
	}
	signRaw := func(base string) string {
		sig, err := key.HashAndSign([]byte(base))
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(sig)
	}
	sigBytes := func(h http.Header) []byte {
		s := h.Get("signature")
		b, err := base64.StdEncoding.DecodeString(s[len(sigPrefix) : len(s)-1])
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	t.Run("signs the RFC 9421 signature base with a compact P-256 signature", func(t *testing.T) {
		input, sig, err := CreateSpaceSig(key, sigAuthorization, sigAudience)
		if err != nil {
			t.Fatal(err)
		}
		want := `("authorization" "atproto-space-audience");tag="atproto-space-credential"`
		if input != want || len(sig) != 64 {
			t.Fatalf("%s %d", input, len(sig))
		}
		base := "\"authorization\": " + sigAuthorization + "\n\"atproto-space-audience\": " + sigAudience + "\n\"@signature-params\": " + input
		pub := key.PublicKey()
		raw := pub.(*atcrypto.P256PublicKey).UncompressedBytes()
		ek := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(raw[1:33]), Y: new(big.Int).SetBytes(raw[33:])}
		d := sha256.Sum256([]byte(base))
		if !ecdsa.Verify(ek, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			t.Fatal("stdlib does not verify the base")
		}
		if err := VerifyCredentialSig(signed(), keyID, nil); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("emits padded base64 and accepts it unpadded", func(t *testing.T) {
		h := signed()
		s := h.Get("signature")
		if !strings.HasSuffix(s, "=:") {
			t.Fatalf("not padded: %s", s)
		}
		h.Set("signature", strings.TrimRight(s[:len(s)-1], "=")+":")
		if err := VerifyCredentialSig(h, keyID, nil); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("requires an audience to sign", func(t *testing.T) {
		if _, err := CreateSpaceSigHeaders(key, sigAuthorization, ""); err == nil {
			t.Fatal("signed without an audience")
		}
	})

	t.Run("signs under the sig label", func(t *testing.T) {
		h := signed()
		if !strings.HasPrefix(h.Get("signature-input"), "sig=(") || !strings.HasPrefix(h.Get("signature"), "sig=:") {
			t.Fatalf("%s / %s", h.Get("signature-input"), h.Get("signature"))
		}
	})

	for name, tag := range map[string]string{"missing": "", "other": `;tag="other"`} {
		t.Run("rejects a "+name+" tag on a credential use", func(t *testing.T) {
			h := signed()
			h.Set("signature-input", strings.Replace(h.Get("signature-input"), `;tag="atproto-space-credential"`, tag, 1))
			expectSigErr(t, VerifyCredentialSig(h, keyID, nil), `missing or malformed signature with tag "atproto-space-credential"`)
		})
	}

	t.Run("finds the signature by its tag, under any label", func(t *testing.T) {
		h := signed()
		h.Set("signature-input", strings.Replace(h.Get("signature-input"), "sig=", "atproto-space-credential=", 1))
		h.Set("signature", strings.Replace(h.Get("signature"), "sig=", "atproto-space-credential=", 1))
		if err := VerifyCredentialSig(h, keyID, nil); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("rejects more than one signature with the tag", func(t *testing.T) {
		h := signed()
		in, sig := h.Get("signature-input"), h.Get("signature")
		h.Set("signature-input", in+", "+strings.Replace(in, "sig=", "other=", 1))
		h.Set("signature", sig+", "+strings.Replace(sig, "sig=", "other=", 1))
		expectSigErr(t, VerifyCredentialSig(h, keyID, nil), "more than one signature")
	})

	t.Run("signs the authorization exactly as sent, whatever its case", func(t *testing.T) {
		m, err := CreateSpaceSigHeaders(key, "atproto-space-credential credential", sigAudience)
		if err != nil {
			t.Fatal(err)
		}
		h := hdrs(m)
		if err := VerifyCredentialSig(h, keyID, nil); err != nil {
			t.Fatal(err)
		}
		h.Set("authorization", sigAuthorization)
		expectSigErr(t, VerifyCredentialSig(h, keyID, nil), "invalid HTTP message signature")
	})

	t.Run("accepts high-S as well as low-S signatures", func(t *testing.T) {
		h := signed()
		sig := sigBytes(h)
		n := elliptic.P256().Params().N
		lowS := new(big.Int).SetBytes(sig[32:])
		if lowS.Cmp(new(big.Int).Rsh(n, 1)) >= 0 {
			t.Fatal("not low-S")
		}
		new(big.Int).Sub(n, lowS).FillBytes(sig[32:])
		h.Set("signature", sigPrefix+base64.StdEncoding.EncodeToString(sig)+":")
		if err := VerifyCredentialSig(h, keyID, nil); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("accepts optional credential parameters and other signature labels", func(t *testing.T) {
		input := `("authorization" "atproto-space-audience");alg="ecdsa-p256-sha256";keyid="` + keyID + `";tag="atproto-space-credential"`
		base := "\"authorization\": " + sigAuthorization + "\n\"atproto-space-audience\": " + sigAudience + "\n\"@signature-params\": " + input
		h := hdrs(map[string]string{
			"authorization":          sigAuthorization,
			"atproto-space-audience": sigAudience,
			"signature-input":        `other=("authorization");keyid="other", cred=` + input,
			"signature":              "other=:YWJj:, cred=:" + signRaw(base) + ":",
		})
		if err := VerifyCredentialSig(h, keyID, nil); err != nil {
			t.Fatal(err)
		}
	})

	for _, name := range []string{"authorization", "atproto-space-audience"} {
		h := signed()
		h.Set(name, h.Get(name)+"-changed")
		expectSigErr(t, VerifyCredentialSig(h, keyID, nil), "")

		h = signed()
		h.Add(name, h.Get(name))
		expectSigErr(t, VerifyCredentialSig(h, keyID, nil), "malformed")
	}
	for _, name := range []string{"authorization", "atproto-space-audience", "signature-input", "signature"} {
		h := signed()
		h.Del(name)
		expectSigErr(t, VerifyCredentialSig(h, keyID, nil), "")
	}

	t.Run("requires the audience to be covered by the signature", func(t *testing.T) {
		input := `("authorization");tag="atproto-space-credential"`
		base := "\"authorization\": " + sigAuthorization + "\n\"@signature-params\": " + input
		h := hdrs(map[string]string{
			"authorization":          sigAuthorization,
			"atproto-space-audience": sigAudience,
			"signature-input":        "sig=" + input,
			"signature":              sigPrefix + signRaw(base) + ":",
		})
		expectSigErr(t, VerifyCredentialSig(h, keyID, nil), "must cover")
	})

	t.Run("rejects another signing key", func(t *testing.T) {
		m, _ := CreateSpaceSigHeaders(newP256(t), sigAuthorization, sigAudience)
		expectSigErr(t, VerifyCredentialSig(hdrs(m), keyID, nil), "invalid HTTP message signature")
	})

	t.Run("rejects an optional keyid that differs from the credential key", func(t *testing.T) {
		h := signed()
		h.Set("signature-input", h.Get("signature-input")+`;keyid="`+didKeyOf(t, newP256(t))+`"`)
		expectSigErr(t, VerifyCredentialSig(h, keyID, nil), "keyid does not match the expected key")
	})

	for name, comps := range map[string]string{
		"missing authorization":           `("atproto-space-audience")`,
		"reversed headers":                `("atproto-space-audience" "authorization")`,
		"additional header":               `("authorization" "atproto-space-audience" "content-type")`,
		"duplicate component":             `("authorization" "authorization" "atproto-space-audience")`,
		"unsupported component parameter": `("authorization";sf "atproto-space-audience")`,
		"malformed input":                 `not-a-list`,
	} {
		h := signed()
		h.Set("signature-input", "sig="+comps+`;tag="atproto-space-credential"`)
		err := VerifyCredentialSig(h, keyID, nil)
		expectSigErr(t, err, "")
		if !strings.Contains(err.Error(), "must cover exactly") && !strings.Contains(err.Error(), "missing or malformed") {
			t.Fatalf("%s: %v", name, err)
		}
	}

	t.Run("rejects changed signature parameters", func(t *testing.T) {
		h := signed()
		h.Set("signature-input", h.Get("signature-input")+`;alg="ecdsa-p256-sha256"`)
		expectSigErr(t, VerifyCredentialSig(h, keyID, nil), "invalid HTTP message signature")
	})

	t.Run("rejects other algorithms", func(t *testing.T) {
		h := signed()
		h.Set("signature-input", h.Get("signature-input")+`;alg="ecdsa-p384-sha384"`)
		expectSigErr(t, VerifyCredentialSig(h, keyID, nil), "algorithm")
	})

	t.Run("rejects other key types", func(t *testing.T) {
		other := newK256(t)
		if _, err := CreateSpaceSigHeaders(other, sigAuthorization, sigAudience); err == nil || !strings.Contains(err.Error(), "P-256") {
			t.Fatal(err)
		}
		expectSigErr(t, VerifyCredentialSig(signed(), didKeyOf(t, other), nil), "P-256")
	})

	for _, s := range []string{"not-a-byte-sequence", ":YWJj:", ":!!!:"} {
		h := signed()
		h.Set("signature", "sig="+s)
		expectSigErr(t, VerifyCredentialSig(h, keyID, nil), "")
	}

	t.Run("rejects a DER-encoded signature", func(t *testing.T) {
		h := signed()
		compact := sigBytes(h)
		var ints []byte
		for _, v := range [][]byte{compact[:32], compact[32:]} {
			b := v
			if v[0]&0x80 != 0 {
				b = append([]byte{0}, v...)
			}
			ints = append(ints, 2, byte(len(b)))
			ints = append(ints, b...)
		}
		der := append([]byte{0x30, byte(len(ints))}, ints...)
		h.Set("signature", sigPrefix+base64.StdEncoding.EncodeToString(der)+":")
		expectSigErr(t, VerifyCredentialSig(h, keyID, nil), "")
	})
}

func TestHTTPSigVectors(t *testing.T) {
	for i, v := range loadVectors(t).HTTPSig {
		if err := VerifyCredentialSig(hdrs(v.Headers), v.KeyDid, nil); err != nil {
			t.Errorf("vector %d: %v", i, err)
		}
	}
}

// Whoever sends a token or publishes a DID document chooses the key in it, and
// decoding base58 takes time that grows with the square of its length.
func TestLongDIDKeyIsNotDecoded(t *testing.T) {
	// "0" is not in the base58 alphabet, so decoding it would fail with another
	// error, and at once.
	long := "did:key:z" + strings.Repeat("0", maxDIDKeyLen)
	_, parsed := ParseDIDKey(long)
	_, encapsulated := Encapsulate(long)
	_, verified := matchesSignature(long, &ParsedToken{}, nil)
	for name, err := range map[string]error{"ParseDIDKey": parsed, "Encapsulate": errors.Unwrap(encapsulated), "matchesSignature": verified} {
		if err == nil || !strings.Contains(err.Error(), "too long") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// IsP256DIDKey doesn't say why not. Decoding this takes seconds.
	start := time.Now()
	if IsP256DIDKey("did:key:z" + strings.Repeat("9", 900_000)) {
		t.Error("IsP256DIDKey accepted it")
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("IsP256DIDKey took %v", took)
	}
}
