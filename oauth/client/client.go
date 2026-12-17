package client

import "slices"

type Client struct {
	Metadata *Metadata
	// Keys are what a confidential client signs its assertions with.
	Keys []Key
}

// IsRedirectURIAllowed reports whether the client registered requestedURI. Like
// the reference's compareRedirectUri it wants an exact match, except that a
// loopback URI registered without a port matches any port: a native app listens on
// one the system picks, so it can't register it (RFC 8252 §7.3).
func (c *Client) IsRedirectURIAllowed(requestedURI string) bool {
	if slices.Contains(c.Metadata.RedirectURIs, requestedURI) {
		return true
	}
	// Parse it once. It and the list can both be long.
	requested, err := parseWebURL(requestedURI)
	if err != nil || !isLoopbackHost(requested.host) {
		return false
	}
	return slices.ContainsFunc(c.Metadata.RedirectURIs, func(uri string) bool {
		registered, err := parseWebURL(uri)
		return err == nil && sameExceptPort(registered, requested)
	})
}

// sameExceptPort reports whether requested is registered, on any port if registered
// has none.
func sameExceptPort(registered, requested *webURL) bool {
	a, b := *registered, *requested
	if a.port == "" {
		b.port = ""
	}
	a.rawPath, b.rawPath = "", ""
	return a == b
}
