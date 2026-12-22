package helpers

import (
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// This will confirm to the regex in the application if 5 chars are used for each side of the -
// /^[A-Z2-7]{5}-[A-Z2-7]{5}$/
var letters = []rune("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

// The error writers below predate internal/xrpc, which new code should use: they
// take a string that some callers fill with an error's name and others with its
// message. They put it where it belongs and fill in the other half, so that a
// response always has both, as the reference's do.

// InputError writes a 400. custom is the error's name ("InvalidToken") or, if
// it is not one word, its message.
//
// Deprecated: use xrpc.Fail or xrpc.InvalidRequest.
func InputError(e echo.Context, custom *string) error {
	name, message := split(custom)
	return xrpc.Fail(e, 400, name, message)
}

// StatusClientClosedRequest is xrpc.StatusClientClosedRequest.
const StatusClientClosedRequest = xrpc.StatusClientClosedRequest

// ServerError writes a 500, or a 499 if the client has gone. suffix is logged.
// The response does not include it.
//
// Deprecated: use xrpc.InternalError.
func ServerError(e echo.Context, suffix *string) error {
	var cause error
	if suffix != nil {
		cause = errors.New(*suffix)
	}
	return xrpc.InternalError(e, cause)
}

// UnauthorizedError writes a 401.
//
// Deprecated: use xrpc.Fail or xrpc.AuthMissing.
func UnauthorizedError(e echo.Context, suffix *string) error {
	name, message := split(suffix)
	return xrpc.Fail(e, 401, name, message)
}

// ForbiddenError writes a 403.
//
// Deprecated: use xrpc.Fail.
func ForbiddenError(e echo.Context, suffix *string) error {
	name, message := split(suffix)
	return xrpc.Fail(e, 403, name, message)
}

// split tells an error's name from a message by its form.
func split(custom *string) (name, message string) {
	if custom == nil {
		return "", ""
	}
	for _, c := range *custom {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return "", *custom
		}
	}
	return *custom, ""
}

// InvalidTokenError writes the 400 for an unusable token.
//
// Deprecated: use xrpc.InvalidToken, which takes the reason.
func InvalidTokenError(e echo.Context) error {
	return xrpc.InvalidToken(e, "Token is invalid")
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

// InsufficientScopeError answers 403, in the reference PDS's form, when the
// session's scopes do not cover the operation. requiredScope is the scope that
// would have permitted it (e.g. "repo:app.bsky.feed.post?action=create"); its
// values may be query-escaped.
func InsufficientScopeError(e echo.Context, requiredScope string) error {
	return xrpc.Fail(e, http.StatusForbidden, "ScopeMissingError", `Missing required scope "`+plainScope.Replace(requiredScope)+`"`)
}

// plainScope undoes the escapes that oauth-scopes leaves out of a scope
// (syntax-string.ts ALLOWED_SCOPE_CHARS).
var plainScope = strings.NewReplacer("%3A", ":", "%2F", "/", "%2B", "+", "%2C", ",", "%40", "@", "%25", "%")

// ExpiredTokenError writes the 400 for an expired token.
//
// Deprecated: use xrpc.ExpiredToken.
func ExpiredTokenError(e echo.Context) error {
	return xrpc.ExpiredToken(e)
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
