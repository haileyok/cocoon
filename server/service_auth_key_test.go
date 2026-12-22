package server

import (
	"math/big"
	"strings"
	"testing"

	indigocrypto "github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/golang-jwt/jwt/v4"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// secp256k1 group order, for building the high-S twin of a signature.
var k256N, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)

func TestES256KVerify(t *testing.T) {
	k, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	m := &ES256KSigningMethod{alg: "ES256K"}
	msg := "header.payload"
	sig, err := k.HashAndSign([]byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	high := make([]byte, 64)
	copy(high, sig[:32])
	new(big.Int).Sub(k256N, new(big.Int).SetBytes(sig[32:])).FillBytes(high[32:])
	other, _ := atcrypto.GenerateK256()

	if err := m.Verify(msg, jwt.EncodeSegment(sig), k.PublicKey()); err != nil {
		t.Errorf("low-S signature rejected: %v", err)
	}
	// Service-auth JWTs from other implementations may be high-S.
	if err := m.Verify(msg, jwt.EncodeSegment(high), k.PublicKey()); err != nil {
		t.Errorf("high-S signature rejected: %v", err)
	}
	if err := m.Verify(msg, jwt.EncodeSegment(sig), other.PublicKey()); err == nil {
		t.Error("signature verified under the wrong key")
	}
	if err := m.Verify(msg+"x", jwt.EncodeSegment(sig), k.PublicKey()); err == nil {
		t.Error("signature verified over different content")
	}
}

// A key of an unexpected type, such as an indigo key, is an error, not a panic.
func TestES256KVerifyRejectsForeignKey(t *testing.T) {
	ik, err := indigocrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	ipub, _ := ik.PublicKey()
	m := &ES256KSigningMethod{alg: "ES256K"}
	// A signature that is valid for ipub: only the key-type check can
	// reject it.
	sig, err := ik.HashAndSign([]byte("a.b"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ipub.HashAndVerify([]byte("a.b"), sig); err != nil {
		t.Fatalf("control: indigo rejects its own signature: %v", err)
	}
	err = m.Verify("a.b", jwt.EncodeSegment(sig), ipub)
	if err == nil || !strings.Contains(err.Error(), "unsupported service-auth key type") {
		t.Fatalf("want unsupported key type error, got %v", err)
	}
}
