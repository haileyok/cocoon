package identity

import (
	"crypto/ecdh"
	"crypto/rand"
	"strings"
	"testing"

	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/mr-tron/base58"
)

// Decoding a key as long as a DID document may be takes 17 s, and validating a
// service token from a did:web anyone hosts does it.
func TestPublicKeyRefusesLongKeysUndecoded(t *testing.T) {
	for _, typ := range []string{"Multikey", "EcdsaSecp256r1VerificationKey2019", "EcdsaSecp256k1VerificationKey2019"} {
		for _, n := range []int{maxMultibaseKeyLen + 1, 1_900_000} {
			// "0" is not in the base58 alphabet, so decoding it would fail with
			// another error, and at once.
			_, err := AtprotoSigningKey("did:web:x.test", []DidDocVerificationMethod{{
				Id: "did:web:x.test#atproto", Type: typ, Controller: "did:web:x.test", PublicKeyMultibase: "z" + strings.Repeat("0", n-1),
			}})
			if err == nil || !strings.Contains(err.Error(), "too long") {
				t.Errorf("%s of %d characters: %v", typ, n, err)
			}
		}
	}
}

func TestPublicKeyAcceptsTheLongestRealKeys(t *testing.T) {
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k256, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	for typ, key := range map[string]string{
		"EcdsaSecp256r1VerificationKey2019": "z" + base58.Encode(p256.PublicKey().Bytes()),
		"Multikey":                          strings.TrimPrefix(k256.PublicKey().DIDKey(), "did:key:"),
	} {
		if _, err := (VerificationMethod{Type: typ, PublicKeyMultibase: key}).PublicKey(); err != nil {
			t.Errorf("%s of %d characters: %v", typ, len(key), err)
		}
	}
}
