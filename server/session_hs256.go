package server

import (
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v4"
)

// Session tokens signed with HS256 look like the reference PDS's, and cost a fraction of
// what ES256 does. The config's SessionHS256 only says which kind new tokens are: both
// are accepted, so that it can be turned on and off while people are signed in.

// sessionSecretInfo sets the secret apart from anything else that may be derived from
// the same key. With another text here, or anything else that makes it another secret,
// everybody who has a token of this kind has to sign in again.
const sessionSecretInfo = "cocoon session token HS256 v1"

// sessionMAC is HMAC-SHA256 with the secret for session tokens. The secret is nowhere
// else, so whatever prints a Server doesn't print it.
type sessionMAC func(text []byte) []byte

// newSessionMAC derives the secret from the server's signing key. So jwk.key is still all
// that sessions depend on besides the database, in a backup too, and servers that share a
// database accept each other's tokens.
func newSessionMAC(key *ecdsa.PrivateKey) (sessionMAC, error) {
	private, err := key.Bytes()
	if err != nil {
		return nil, fmt.Errorf("reading the signing key: %w", err)
	}
	secret, err := hkdf.Key(sha256.New, private, nil, sessionSecretInfo, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("deriving the secret for session tokens: %w", err)
	}
	return func(text []byte) []byte {
		h := hmac.New(sha256.New, secret)
		h.Write(text)
		return h.Sum(nil)
	}, nil
}

// sign returns a token that is the reference's to the byte, but for sid at its end.
func (m sessionMAC) sign(c issuedClaims) (string, error) {
	text, err := jwtText(struct {
		Type      string `json:"typ"`
		Algorithm string `json:"alg"`
	}{sessionTyp(c.Scope), jwt.SigningMethodHS256.Alg()}, struct {
		Scope     string `json:"scope"`
		Audience  string `json:"aud"`
		Subject   string `json:"sub"`
		TokenID   string `json:"jti,omitempty"`
		IssuedAt  int64  `json:"iat"`
		ExpiresAt int64  `json:"exp"`
		SessionID string `json:"sid"`
	}{c.Scope, c.Audience, c.Subject, c.TokenID, c.IssuedAt, c.ExpiresAt, c.SessionID})
	if err != nil {
		return "", err
	}
	return string(base64.RawURLEncoding.AppendEncode(append(text, '.'), m(text))), nil
}

// signed reports whether a token's signature was made with the secret.
func (m sessionMAC) signed(token string) bool {
	i := strings.LastIndexByte(token, '.')
	signature, err := jwt.DecodeSegment(token[i+1:])
	return i > 0 && err == nil && hmac.Equal(signature, m([]byte(token[:i])))
}
