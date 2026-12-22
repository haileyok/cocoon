package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/space"
	"github.com/labstack/echo/v4"
)

// The authorization schemes the reference PDS knows (pds/src/auth-verifier.ts
// AuthType).
const (
	schemeBasic  = "Basic"
	schemeBearer = "Bearer"
	schemeDPoP   = "DPoP"
)

// parseAuthorization splits the Authorization header. The scheme is one of the
// constants above or space.CredentialScheme, whatever its case in the header, or
// "" if there is no header. Anything else is the reference's 400.
func parseAuthorization(r *http.Request) (scheme, token string, err error) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return "", "", nil
	}
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || strings.Contains(token, " ") {
		return "", "", xrpc.ErrInvalidToken("Malformed authorization header")
	}
	for _, known := range []string{schemeBearer, schemeDPoP, schemeBasic, space.CredentialScheme} {
		if strings.EqualFold(scheme, known) {
			return known, token, nil
		}
	}
	return "", "", xrpc.ErrInvalidToken("Unsupported authorization type: " + scheme)
}

// unverifiedToken is a JWT whose signature hasn't been checked.
type unverifiedToken struct {
	text           string
	header, claims map[string]any // as text has them
}

// decodeToken reads a JWT's header and claims without checking its signature, to
// tell what kind of token it is.
func decodeToken(token string) (t unverifiedToken, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return unverifiedToken{}, false
	}
	t.text = token
	for i, dst := range []*map[string]any{&t.header, &t.claims} {
		b, err := jwt.DecodeSegment(parts[i])
		if err != nil || json.Unmarshal(b, dst) != nil || *dst == nil {
			return unverifiedToken{}, false
		}
	}
	return t, true
}

// setAuthHeaders keeps shared caches from storing an answer that depends on who
// asked. Every path that looks at a request's credentials calls it once it has
// parsed the header, before it decides anything.
func setAuthHeaders(e echo.Context) {
	h := e.Response().Header()
	h.Set("Cache-Control", "private")
	addVary(h, "Authorization")
}
