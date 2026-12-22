// Package jws checks the signatures of JWTs that OAuth clients send: DPoP proofs
// and client assertions. It accepts the keys and algorithms the reference does.
package jws

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"gitlab.com/yawning/secp256k1-voi/secec"
)

// Algs are the algorithms to advertise, the reference's VERIFY_ALGOS in its
// order. Like the reference, Verify also takes EdDSA.
var Algs = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES256K", "ES384", "ES512"}

// Curves are the curves of the ECDSA algorithms.
var Curves = map[string]string{"ES256": "P-256", "ES256K": "secp256k1", "ES384": "P-384", "ES512": "P-521"}

var (
	// ErrBadSignature is worded as jose, the reference's JWT library, words it.
	ErrBadSignature = errors.New("signature verification failed")
	// ErrUnusableKey wraps everything that is wrong with the key itself.
	ErrUnusableKey = errors.New("unusable key")
)

// The sizes of RSA key the reference verifies with: jose sets the lower limit, and
// OpenSSL the upper one (OPENSSL_RSA_MAX_MODULUS_BITS).
const minRSABits, maxRSABits = 2048, 16384

// Verify checks signature over signed with a public key, given as a JWK, and
// returns the key's SHA-256 thumbprint (RFC 7638).
func Verify(key map[string]any, alg, signed, signature string) (thumbprint string, err error) {
	if curve, ok := Curves[alg]; ok && (key["kty"] != "EC" || key["crv"] != curve) {
		return "", fmt.Errorf("%w: %s with a %v %v key", ErrUnusableKey, alg, key["kty"], key["crv"])
	}
	if alg == "ES256K" {
		return verifyES256K(key, signed, signature)
	}
	// Only what identifies the key. Its other members are the caller's business.
	params := map[string]any{}
	for _, name := range []string{"kty", "crv", "x", "y", "n", "e"} {
		if v, ok := key[name]; ok {
			params[name] = v
		}
	}
	b, err := json.Marshal(params)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnusableKey, err)
	}
	parsed, err := jwk.ParseKey(b)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnusableKey, err)
	}
	var public any
	if err := parsed.Raw(&public); err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnusableKey, err)
	}
	switch p := public.(type) {
	case *rsa.PublicKey:
		// The sender chooses the key, and Go verifies with a modulus of any size, in
		// time that grows with more than its square. OpenSSL, and so the reference,
		// calls the signature bad.
		if bits := p.N.BitLen(); bits < minRSABits {
			return "", fmt.Errorf("%w: RSA key of %d bits", ErrUnusableKey, bits)
		} else if bits > maxRSABits {
			return "", fmt.Errorf("%w: RSA key of %d bits", ErrBadSignature, bits)
		}
	case *ecdsa.PublicKey:
		if _, err := p.ECDH(); err != nil { // is it on the curve?
			return "", fmt.Errorf("%w: %w", ErrUnusableKey, err)
		}
	}
	method := jwt.GetSigningMethod(alg)
	if method == nil {
		return "", fmt.Errorf("%w: no signing method %q", ErrUnusableKey, alg)
	}
	switch err := method.Verify(signed, signature, public); {
	case errors.Is(err, jwt.ErrInvalidKey), errors.Is(err, jwt.ErrInvalidKeyType):
		return "", fmt.Errorf("%w: %w", ErrUnusableKey, err)
	case err != nil:
		return "", fmt.Errorf("%w: %w", ErrBadSignature, err)
	}
	thumb, err := parsed.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnusableKey, err)
	}
	return base64.RawURLEncoding.EncodeToString(thumb), nil
}

// verifyES256K is Verify for secp256k1, which neither the JWT nor the JWK library
// supports.
func verifyES256K(jwk map[string]any, signed, signature string) (string, error) {
	point := []byte{4} // SEC 1 uncompressed
	for _, name := range []string{"x", "y"} {
		v, _ := jwk[name].(string)
		b, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil || len(b) != 32 {
			return "", fmt.Errorf("%w: bad secp256k1 coordinate %s", ErrUnusableKey, name)
		}
		point = append(point, b...)
	}
	key, err := secec.NewPublicKey(point)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnusableKey, err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrBadSignature, err)
	}
	digest := sha256.Sum256([]byte(signed))
	// A high S is valid in a JWT.
	if !key.Verify(digest[:], sig, &secec.ECDSAOptions{Hash: crypto.SHA256, Encoding: secec.EncodingCompact}) {
		return "", ErrBadSignature
	}
	thumb := sha256.Sum256(fmt.Appendf(nil, `{"crv":"secp256k1","kty":"EC","x":"%s","y":"%s"}`,
		base64.RawURLEncoding.EncodeToString(point[1:33]), base64.RawURLEncoding.EncodeToString(point[33:])))
	return base64.RawURLEncoding.EncodeToString(thumb[:]), nil
}
