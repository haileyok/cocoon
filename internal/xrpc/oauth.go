package xrpc

import (
	"net/http"
	"strings"

	"github.com/haileyok/cocoon/internal/jsonscan"
)

// IsOAuth reports whether path is an endpoint that the reference's OAuth
// provider serves to programs. Those have their own conventions: errors are
// {"error","error_description"} with the codes of RFC 6749, JSON is sent as
// plain application/json without an ETag, and every response has the CORS
// headers of a preflight.
func IsOAuth(path string) bool {
	switch path {
	case "/oauth/par", "/oauth/token", "/oauth/revoke", "/oauth/jwks", "/.well-known/oauth-authorization-server":
		return true
	}
	return false
}

// oauthErrorBody is what the provider makes of an error that isn't its own
// (oauth-provider/src/errors/error-parser.ts).
func oauthErrorBody(status int, name, message string) []byte {
	switch {
	case status >= http.StatusInternalServerError:
		name, message = "server_error", "Server error"
	case name == "" || name != strings.ToLower(name): // an XRPC name
		name = "invalid_request"
	}
	b := make([]byte, 0, len(name)+len(message)+32)
	b = append(b, `{"error":`...)
	b = jsonscan.AppendString(b, name)
	b = append(b, `,"error_description":`...)
	b = jsonscan.AppendString(b, message)
	return append(b, '}')
}
