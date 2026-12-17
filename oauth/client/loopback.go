package client

import (
	"net/url"
	"slices"
	"strings"
)

// loopbackParams are what an app in development can say about itself in its
// client_id, such as "http://localhost?scope=atproto". There is nothing to fetch
// for it.
type loopbackParams struct {
	scope        string
	redirectURIs []string
}

// parseLoopbackClientID reports whether clientID is a loopback client
// (oauth-client-id-loopback.ts): exactly "http://localhost", perhaps a "/", and a
// query with nothing but one scope and redirect URIs on a loopback address. This
// works on the text, not on a parsed URL, so that no other spelling passes.
func parseLoopbackClientID(clientID string) (params loopbackParams, ok bool) {
	rest, ok := strings.CutPrefix(clientID, "http://localhost")
	if !ok || strings.Contains(rest, "#") {
		return params, false
	}
	query, ok := strings.CutPrefix(strings.TrimPrefix(rest, "/"), "?")
	if !ok && query != "" {
		return params, false
	}
	for param := range strings.SplitSeq(query, "&") {
		if param == "" {
			continue
		}
		name, value, _ := strings.Cut(param, "=")
		name, nameErr := url.QueryUnescape(name)
		value, valueErr := url.QueryUnescape(value)
		switch {
		case nameErr != nil || valueErr != nil:
			return params, false
		case name == "scope" && params.scope == "" && oauthScope.MatchString(value):
			params.scope = value
		case name == "redirect_uri" && len(checkLoopbackRedirectURI(value)) == 0:
			params.redirectURIs = append(params.redirectURIs, value)
		default:
			return params, false
		}
	}
	return params, true
}

// loopbackMetadata is the metadata of a loopback client
// (atproto-loopback-client-metadata.ts).
func loopbackMetadata(clientID string, params loopbackParams) (*Metadata, error) {
	if params.scope == "" {
		params.scope = "atproto"
	}
	if params.redirectURIs == nil {
		params.redirectURIs = []string{"http://127.0.0.1/", "http://[::1]/"}
	}
	scopes := strings.Split(params.scope, " ")
	if !slices.Contains(scopes, "atproto") {
		return nil, invalidMetadata(`Invalid loopback client id "%s": ATProto Loopback ClientID must include "atproto" scope`, clientID)
	}
	if scope := firstDuplicate(scopes); scope != "" {
		return nil, invalidMetadata(`Duplicate scope "%s"`, scope)
	}
	return &Metadata{
		ClientID:                clientID,
		ClientName:              "Development client",
		ClientURI:               "http://localhost",
		RedirectURIs:            params.redirectURIs,
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		ApplicationType:         "native",
		DpopBoundAccessTokens:   true,
		Scope:                   params.scope,
		TokenEndpointAuthMethod: "none",
	}, nil
}
