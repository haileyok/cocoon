// Package wire holds the key and token primitives the conformance tools use.
// It shares no code with either server under test.
package wire

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
)

// Key is a P-256 signing key.
type Key struct{ priv *ecdsa.PrivateKey }

func NewKey() *Key {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err) // crypto/rand does not fail
	}
	return &Key{k}
}

// Multikey is the public key as DID documents write it.
func (k *Key) Multikey() string {
	pub := elliptic.MarshalCompressed(elliptic.P256(), k.priv.X, k.priv.Y)
	return "z" + B58Encode(append([]byte{0x80, 0x24}, pub...))
}

// JWK is the public key as DPoP proofs and JWKS documents write it.
func (k *Key) JWK() map[string]any {
	pad := func(n *big.Int) string { return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32))) }
	return map[string]any{"kty": "EC", "crv": "P-256", "x": pad(k.priv.X), "y": pad(k.priv.Y)}
}

// SignJWT signs with ES256, low-S as atproto requires.
func (k *Key) SignJWT(header, claims map[string]any) string {
	h := map[string]any{"alg": "ES256"}
	for n, v := range header {
		h[n] = v
	}
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err) // only plain maps are passed
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(h) + "." + enc(claims)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, sum[:])
	if err != nil {
		panic(err)
	}
	n := elliptic.P256().Params().N
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		s.Sub(n, s)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

const b58alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func B58Encode(b []byte) string {
	n, mod := new(big.Int).SetBytes(b), new(big.Int)
	var out []byte
	for n.Sign() > 0 {
		n.DivMod(n, big.NewInt(58), mod)
		out = append([]byte{b58alphabet[mod.Int64()]}, out...)
	}
	return string(out)
}
