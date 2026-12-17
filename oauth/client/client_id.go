package client

import (
	"net/url"
	"strings"

	"github.com/haileyok/cocoon/oauth/oautherr"
)

// parseClientID checks that a client_id is one whose metadata may be looked up,
// before anything is requested from the address it names
// (oauth-client-id-discoverable.ts): an https URL on a public domain name, with a
// path that names a document and is written in its normal form. So
// "https://app.dev/" is not a client, and "https://app.dev/a/../c.json" is not
// another name for "https://app.dev/c.json".
func parseClientID(clientID string) (*webURL, error) {
	if !strings.HasPrefix(clientID, "http://") && !strings.HasPrefix(clientID, "https://") {
		if u, err := url.Parse(clientID); err != nil || u.Scheme == "" {
			return nil, &documentError{reason: "Invalid URL"}
		}
		return nil, &documentError{reason: `URL must use the "https:" or "http:" protocol`}
	}
	u, err := parseWebURL(clientID)
	if err != nil {
		return nil, &documentError{reason: "Invalid URL"}
	}
	if u.scheme != "https" || u.credentials != "" || len(u.fragment) > 1 ||
		strings.HasSuffix(u.path, "/") || u.rawPath != u.path ||
		u.isIP() || !strings.Contains(u.host, ".") || strings.HasSuffix(u.host, ".local") {
		return nil, invalidMetadata(`Invalid client ID "%s"`, clientID)
	}
	if isLocalHostname(u.host) {
		return nil, oautherr.New(oautherr.InvalidClientID, "The client_id's TLD must not be a local hostname", nil)
	}
	return u, nil
}

// validateForClientID checks what metadata says about whose client it is against
// where it was found (client-manager.ts validateDiscoverableClientMetadata).
// Serving the document proves control of the client_id's site, and of no other.
func validateForClientID(id *webURL, metadata *Metadata) error {
	if metadata.ClientID == "" {
		return invalidMetadata("client_id is required for discoverable clients")
	}
	if metadata.ClientURI != "" {
		u, err := parseWebURL(metadata.ClientURI)
		if err != nil || u.origin() != id.origin() {
			return invalidMetadata("client_uri must have the same origin as the client_id")
		}
		if u.path != id.path && !strings.HasPrefix(id.path, strings.TrimSuffix(u.path, "/")+"/") {
			return invalidMetadata("client_uri must be a parent URL of the client_id")
		}
	}

	// Nothing stops two apps on a device from claiming the same private-use
	// scheme. Tying it to the client_id keeps one app from registering another's
	// and being sent its codes.
	scheme := reverseDomain(id.host)
	for _, uri := range metadata.RedirectURIs {
		if used := privateUseScheme(uri); used != "" && used != scheme {
			return invalidRedirectURI("Private-Use URI Scheme redirect URI, for discoverable client metadata, must be the fully qualified domain name (FQDN) of the client_id, in reverse order (%s:)", scheme)
		}
	}
	return nil
}

// Host is the host of a client_id, to show to users. It is what a browser would
// go to: an internationalised name is in its "xn--" form, so that it can't pass
// for a name it looks like.
func Host(clientID string) string {
	u, err := parseWebURL(clientID)
	if err != nil {
		return clientID
	}
	return u.host
}
