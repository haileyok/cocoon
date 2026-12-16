package helpers

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// This will confirm to the regex in the application if 5 chars are used for each side of the -
// /^[A-Z2-7]{5}-[A-Z2-7]{5}$/
var letters = []rune("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

func InputError(e echo.Context, custom *string) error {
	msg := "InvalidRequest"
	if custom != nil {
		msg = *custom
	}
	return genericError(e, 400, msg)
}

// StatusClientClosedRequest is nginx's status for a request whose client went
// away before the server answered. Nobody receives it; it keeps those
// requests out of the server-error logs and metrics.
const StatusClientClosedRequest = 499

func ServerError(e echo.Context, suffix *string) error {
	if errors.Is(e.Request().Context().Err(), context.Canceled) {
		return genericError(e, StatusClientClosedRequest, "Client closed request")
	}
	msg := "Internal server error"
	if suffix != nil {
		msg += ". " + *suffix
	}
	return genericError(e, 500, msg)
}

func UnauthorizedError(e echo.Context, suffix *string) error {
	msg := "Unauthorized"
	if suffix != nil {
		msg += ". " + *suffix
	}
	return genericError(e, 401, msg)
}

func ForbiddenError(e echo.Context, suffix *string) error {
	msg := "Forbidden"
	if suffix != nil {
		msg += ". " + *suffix
	}
	return genericError(e, 403, msg)
}

func InvalidTokenError(e echo.Context) error {
	return InputError(e, to.StringPtr("InvalidToken"))
}

// InvalidGrantError responds with the RFC 6749 §5.2 invalid_grant error from
// the OAuth token endpoint: the authorization code or refresh token is
// invalid, expired, revoked, or otherwise unusable. OAuth clients treat this
// code as terminal and send the user back through authorization, so only use
// it for definitive rejections — never for transient server failures.
func InvalidGrantError(e echo.Context, description string) error {
	return e.JSON(400, map[string]string{
		"error":             "invalid_grant",
		"error_description": description,
	})
}

// InsufficientScopeError responds 403 per RFC 6750 §3.1 when the session's
// granted scopes do not cover the requested operation. requiredScope is the
// scope that would have permitted it (e.g. "repo:app.bsky.feed.post?action=create").
func InsufficientScopeError(e echo.Context, requiredScope string) error {
	e.Response().Header().Set("WWW-Authenticate", fmt.Sprintf(`DPoP error="insufficient_scope", error_description="Missing required scope %s"`, requiredScope))
	e.Response().Header().Add("access-control-expose-headers", "WWW-Authenticate")
	return e.JSON(403, map[string]string{
		"error":   "insufficient_scope",
		"message": "Missing required scope " + requiredScope,
	})
}

func ExpiredTokenError(e echo.Context) error {
	// WARN: See https://github.com/bluesky-social/atproto/discussions/3319
	return e.JSON(400, map[string]string{
		"error":   "ExpiredToken",
		"message": "*",
	})
}

func genericError(e echo.Context, code int, msg string) error {
	return e.JSON(code, map[string]string{
		"error": msg,
	})
}

func RandomVarchar(length int) string {
	// letters has 32 entries, which divides 256 evenly, so a byte mod len(letters)
	// is an unbiased index into the alphabet.
	raw := make([]byte, length)
	if _, err := crand.Read(raw); err != nil {
		panic(err)
	}
	b := make([]rune, length)
	for i, v := range raw {
		b[i] = letters[int(v)%len(letters)]
	}
	return string(b)
}

func RandomHex(n int) (string, error) {
	bytes := make([]byte, n)
	if _, err := crand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func RandomBytes(n int) []byte {
	bs := make([]byte, n)
	crand.Read(bs)
	return bs
}

func ParseJWKFromBytes(b []byte) (jwk.Key, error) {
	return jwk.ParseKey(b)
}

func OauthParseHtu(htu string) (string, error) {
	u, err := url.Parse(htu)
	if err != nil {
		return "", errors.New("`htu` is not a valid URL")
	}

	if u.User != nil {
		_, containsPass := u.User.Password()
		if u.User.Username() != "" || containsPass {
			return "", errors.New("`htu` must not contain credentials")
		}
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("`htu` must be http or https")
	}

	return OauthNormalizeHtu(u), nil
}

// OauthNormalizeHtu reduces a DPoP htu, or the request URL it is checked
// against, to origin plus path, as the reference does (origin + pathname):
// lower-case scheme and host, no default port, the escaped path ("/" when
// empty), and no query or fragment. Comparing u.RawPath instead, which is
// empty for ordinary paths, left the path unchecked.
func OauthNormalizeHtu(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	if (scheme == "https" && strings.HasSuffix(host, ":443")) || (scheme == "http" && strings.HasSuffix(host, ":80")) {
		host = host[:strings.LastIndex(host, ":")]
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path
}
