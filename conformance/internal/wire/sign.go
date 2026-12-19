// Package wire holds the key and token primitives the conformance tools use.
// It shares no code with either server under test.
package wire

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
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

// ParseJWK reads a private P-256 JWK.
func ParseJWK(b []byte) (*Key, error) {
	var j struct{ X, Y, D string }
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, err
	}
	k := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}}
	for _, f := range []struct {
		s  string
		to **big.Int
	}{{j.X, &k.X}, {j.Y, &k.Y}, {j.D, &k.D}} {
		raw, err := base64.RawURLEncoding.DecodeString(f.s)
		if err != nil || len(raw) == 0 {
			return nil, errors.New("not a private P-256 JWK")
		}
		*f.to = new(big.Int).SetBytes(raw)
	}
	return &Key{k}, nil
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

// Secret derives 32 bytes from the private key with HKDF-SHA256.
func (k *Key) Secret(info string) ([]byte, error) {
	return hkdf.Key(sha256.New, k.priv.D.FillBytes(make([]byte, 32)), nil, info, 32)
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
	return input + "." + base64.RawURLEncoding.EncodeToString(k.Sign([]byte(input)))
}

// Sign returns a compact, low-S signature over sha256(msg).
func (k *Key) Sign(msg []byte) []byte {
	sum := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, sum[:])
	if err != nil {
		panic(err)
	}
	n := elliptic.P256().Params().N
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		s.Sub(n, s)
	}
	return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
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
