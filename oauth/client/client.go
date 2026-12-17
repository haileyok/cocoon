package client

import (
	"slices"

	"github.com/lestrrat-go/jwx/v2/jwk"
)

type Client struct {
	Metadata *Metadata
	JWKS     jwk.Set
}

// IsRedirectURIAllowed reports whether the client registered a redirect URI that
// matches requestedURI.
func (c *Client) IsRedirectURIAllowed(requestedURI string) bool {
	return slices.ContainsFunc(c.Metadata.RedirectURIs, func(registered string) bool {
		return redirectURIMatches(registered, requestedURI)
	})
}

// redirectURIMatches is the reference's compareRedirectUri: an exact match, except
// that a loopback URI registered without a port matches any port. A native app
// listens on one the system picks, so it can't register it (RFC 8252 §7.3).
func redirectURIMatches(registered, requested string) bool {
	if registered == requested {
		return true
	}
	a, err := parseWebURL(registered)
	if err != nil || !isLoopbackHost(a.host) {
		return false
	}
	b, err := parseWebURL(requested)
	if err != nil {
		return false
	}
	if a.port == "" {
		b.port = ""
	}
	a.rawPath, b.rawPath = "", ""
	return *a == *b
}
