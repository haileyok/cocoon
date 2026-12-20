package client

import (
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/lestrrat-go/jwx/v2/jwk"
)

type Client struct {
	Metadata          *Metadata
	JWKS              jwk.Set
	IsLocalhostClient bool
}

func (c *Client) IsRedirectURIAllowed(requestedURI string) bool {
	if c.IsLocalhostClient {
		ru, err := url.Parse(requestedURI)
		if err != nil || ru.Scheme != "http" || !isLoopbackHost(ru.Hostname()) {
			return false
		}
		for _, registered := range c.Metadata.RedirectURIs {
			reg, err := url.Parse(registered)
			if err != nil {
				continue
			}
			if reg.Hostname() == ru.Hostname() && reg.Path == ru.Path {
				return true
			}
		}
		return false
	}
	if slices.Contains(c.Metadata.RedirectURIs, requestedURI) {
		return true
	}

	// RFC 8252 §7.3: native apps can pick a port at runtime. Like the
	// reference PDS, only allow this when no port was registered.
	if c.Metadata.ApplicationType != "native" {
		return false
	}
	u, err := url.Parse(requestedURI)
	if err != nil || u.Scheme != "http" || u.User != nil {
		return false
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return false
	}
	host := strings.TrimSuffix(u.Host, ":"+u.Port())
	if host != "127.0.0.1" && host != "[::1]" {
		return false
	}
	// Keep the rest of the URI byte-for-byte, including path escapes and query.
	return slices.Contains(c.Metadata.RedirectURIs, strings.Replace(requestedURI, u.Host, host, 1))
}
