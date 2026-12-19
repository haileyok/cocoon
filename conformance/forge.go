package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/haileyok/cocoon/conformance/internal/wire"
)

// refSecret is the reference's PDS_JWT_SECRET in pair.sh.
const refSecret = "conformance-jwt-secret-0123456789abcdef"

// cocoonSecretInfo is what cocoon derives its secret for HS256 from jwk.key with.
const cocoonSecretInfo = "cocoon session token HS256 v1"

// otherKey makes Forge sign with a key the server doesn't know.
var otherKey = &struct{}{}

// Forge defines ${as}: one of an account's session tokens with its claims
// changed, signed as the server itself would sign it.
func (r *Run) Forge(as, account, kind string, change func(map[string]any), key *struct{}) {
	for i, s := range r.env.sides {
		parts := strings.Split(r.vars[i][account+"."+kind], ".")
		if len(parts) != 3 {
			r.skip("forge "+as, "no "+kind+" token for "+account)
			return
		}
		head, claims := jwtPart(parts[0]), jwtPart(parts[1])
		if change != nil {
			change(claims)
		}
		tok, err := s.signSession(head, claims, key != nil)
		if err != nil {
			r.harnessError("forge "+as, "%v", err)
			return
		}
		r.vars[i][as] = tok
	}
}

func jwtPart(s string) map[string]any {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	v, _ := parseJSON(b)
	m, _ := v.(map[string]any)
	return m
}

func (s *Side) signSession(head, claims map[string]any, wrongKey bool) (string, error) {
	if s.Kind == "ref" {
		secret := refSecret
		if wrongKey {
			secret = "another secret"
		}
		return signHS256(head, claims, []byte(secret)), nil
	}
	key := wire.NewKey()
	if !wrongKey {
		b, err := os.ReadFile(filepath.Join(s.Dir, "jwk.key"))
		if err != nil {
			return "", err
		}
		if key, err = wire.ParseJWK(b); err != nil {
			return "", err
		}
	}
	switch head["alg"] {
	case "ES256":
		return key.SignJWT(head, claims), nil
	case "HS256": // with COCOON_SESSION_HS256
		secret, err := key.Secret(cocoonSecretInfo)
		return signHS256(head, claims, secret), err
	}
	return "", fmt.Errorf("cocoon signs session tokens with %v", head["alg"])
}

func signHS256(head, claims map[string]any, secret []byte) string {
	h, _ := json.Marshal(head)
	c, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
