package server

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
)

// formPostScript submits the form that carries an answer to the client. The
// form's button is for browsers without scripts.
const formPostScript = `document.forms[0].submit()`

// formPostContentSecurityPolicy is browserContentSecurityPolicy with
// formPostScript allowed, by its hash: this is the only page with a script.
var formPostContentSecurityPolicy = func() string {
	sum := sha256.Sum256([]byte(formPostScript))
	return strings.Replace(browserContentSecurityPolicy, "script-src 'none'", "script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'", 1)
}()

// sendToClient ends a request to the authorize endpoint by sending the browser
// back to the client with result.
func (s *Server) sendToClient(e echo.Context, params *provider.ParRequest, result url.Values) error {
	if params.ResponseMode == nil || *params.ResponseMode != "form_post" {
		return e.Redirect(http.StatusSeeOther, s.authorizeRedirectURL(params, result))
	}

	type field struct{ Name, Value string }
	var fields []field
	for name, values := range s.authorizeResponse(params, result) {
		fields = append(fields, field{name, values[0]})
	}
	slices.SortFunc(fields, func(a, b field) int { return strings.Compare(a.Name, b.Name) })

	// html/template only lets http and https into action. An app's own
	// scheme is a reversed domain name; nothing a browser runs has a dot.
	var action any = params.RedirectURI
	if scheme, _, ok := strings.Cut(params.RedirectURI, ":"); ok && strings.Contains(scheme, ".") {
		action = template.URL(params.RedirectURI)
	}

	e.Response().Header().Set("Content-Security-Policy", formPostContentSecurityPolicy)
	return e.Render(http.StatusOK, "form_post.html", map[string]any{
		"Action": action,
		"Fields": fields,
		"Script": template.JS(formPostScript),
	})
}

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
