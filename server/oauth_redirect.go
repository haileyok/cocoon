package server

import (
	"net/url"
	"strings"

	"github.com/haileyok/cocoon/oauth/provider"
)

// authorizeResponse adds to result what goes with every answer from the
// authorize endpoint (RFC 9207 for iss). A state the client didn't send is not
// mentioned; an empty one is sent back empty.
func (s *Server) authorizeResponse(params *provider.ParRequest, result url.Values) url.Values {
	result.Set("iss", "https://"+s.config.Hostname)
	if params.State != nil {
		result.Set("state", *params.State)
	}
	return result
}

// authorizeRedirectURL builds the redirect back to the client, in the query
// unless the client asked for the fragment.
func (s *Server) authorizeRedirectURL(params *provider.ParRequest, result url.Values) string {
	result = s.authorizeResponse(params, result)
	base, _, _ := strings.Cut(params.RedirectURI, "#")
	if params.ResponseMode != nil && *params.ResponseMode == "fragment" {
		return base + "#" + result.Encode()
	}

	// Ours replace parameters of the same name in the redirect_uri, or the
	// client would read its own state rather than the request's. The others
	// are left exactly as the client wrote them.
	base, query, _ := strings.Cut(base, "?")
	var kept []string
	for _, pair := range strings.Split(query, "&") {
		name, _, _ := strings.Cut(pair, "=")
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		}
		if pair != "" && !result.Has(name) {
			kept = append(kept, pair)
		}
	}
	return base + "?" + strings.Join(append(kept, result.Encode()), "&")
}
