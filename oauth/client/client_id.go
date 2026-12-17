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
	if u.scheme != "https" || u.credentials || u.fragment ||
		strings.HasSuffix(u.path, "/") || u.rawPath != u.path ||
		u.isIP() || !strings.Contains(u.host, ".") || strings.HasSuffix(u.host, ".local") {
		return nil, invalidMetadata(`Invalid client ID "%s"`, clientID)
	}
	if isLocalHostname(u.host) {
		return nil, oautherr.New(oautherr.InvalidClientID, "The client_id's TLD must not be a local hostname", nil)
	}
	return u, nil
}
