package server

import (
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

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

// hs256AccessHeader and hs256RefreshHeader are how the tokens begin that sign returns.
var (
	hs256AccessHeader  = base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"` + sessionTyp(accessScope) + `","alg":"HS256"}`))
	hs256RefreshHeader = base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"` + sessionTyp(refreshScope) + `","alg":"HS256"}`))
)

func hs256Header(scope string) string {
	if scope == refreshScope {
		return hs256RefreshHeader
	}
	return hs256AccessHeader
}

// sign returns a token that is the reference's to the byte, but for sid at its end. What it
// writes is what read looks for.
func (m sessionMAC) sign(c issuedClaims) (string, error) {
	claims, err := json.Marshal(struct {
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
	text := append([]byte(hs256Header(c.Scope)), '.')
	text = base64.RawURLEncoding.AppendEncode(text, claims)
	return string(base64.RawURLEncoding.AppendEncode(append(text, '.'), m(text))), nil
}

// read returns what a token for the server aud says, if sign has made it. It takes a third
// of the time of decodeToken and checkSessionToken, on every request with such a token. nil says
// nothing about the token: those two then tell what it is. That goes too for one that has
// the right signature but isn't to the letter as sign writes it, so here is no question of
// what a claim means that comes twice, is null or has another type.
func (m sessionMAC) read(token, aud string) *sessionClaims {
	header, rest, _ := strings.Cut(token, ".")
	if header != hs256AccessHeader && header != hs256RefreshHeader || !m.signed(token) {
		return nil
	}
	claims := rest[:max(0, strings.LastIndexByte(rest, '.'))]
	b, err := base64.RawURLEncoding.DecodeString(claims)
	if err != nil {
		return nil
	}
	f := &writtenClaims{rest: string(b)}
	c := &sessionClaims{Scope: f.text(`{"scope":"`)}
	if f.text(`","aud":"`) != aud {
		return nil
	}
	c.Did = f.text(`","sub":"`)
	if strings.HasPrefix(f.rest, `","jti":"`) {
		c.TokenID = f.text(`","jti":"`)
	}
	f.number(`","iat":`)
	c.ExpiresAt = time.Unix(f.number(`,"exp":`), 0)
	c.SessionID = f.text(`,"sid":"`)
	if f.rest != `"}` || f.other || header != hs256Header(c.Scope) ||
		c.Did == "" || c.SessionID == "" || c.isRefresh() && c.TokenID == "" {
		return nil
	}
	return c
}

// writtenClaims goes through JSON that is known to the letter, but for the values.
type writtenClaims struct {
	rest  string
	other bool // it isn't that JSON
}

// text returns the text that follows after before. The quotation mark at its end stays.
func (f *writtenClaims) text(before string) string {
	rest, ok := strings.CutPrefix(f.rest, before)
	n := 0
	for n < len(rest) && rest[n] != '"' {
		if c := rest[n]; c < ' ' || c > '~' || c == '\\' {
			ok = false // it may stand for something else, or for nothing
		}
		n++
	}
	f.other = f.other || !ok
	f.rest = rest[n:]
	return rest[:n]
}

// number returns the whole number that follows after before.
func (f *writtenClaims) number(before string) (v int64) {
	rest, ok := strings.CutPrefix(f.rest, before)
	n := 0
	for ; n < len(rest) && '0' <= rest[n] && rest[n] <= '9'; n++ {
		v = v*10 + int64(rest[n]-'0')
	}
	// Up to 15 digits are the same as float64, which is what a number is in a map.
	f.other = f.other || !ok || n == 0 || n > 15 || n > 1 && rest[0] == '0'
	f.rest = rest[n:]
	return v
}

// signed reports whether a token's signature was made with the secret.
func (m sessionMAC) signed(token string) bool {
	i := strings.LastIndexByte(token, '.')
	signature, err := jwt.DecodeSegment(token[i+1:])
	return i > 0 && err == nil && hmac.Equal(signature, m([]byte(token[:i])))
}
