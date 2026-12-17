package client

import (
	"encoding/json"
	"maps"
	"testing"
)

// lookUp gets the client whose metadata is publicClient with the given fields
// changed. A nil value removes the field.
func lookUp(t *testing.T, id string, changes map[string]any) (*Client, error) {
	t.Helper()
	fields := map[string]any{}
	if err := json.Unmarshal([]byte(publicClient), &fields); err != nil {
		t.Fatal(err)
	}
	u, err := parseWebURL(id)
	if err != nil {
		t.Fatal(err)
	}
	fields["client_id"] = u.href()
	fields["redirect_uris"] = []string{u.origin() + "/cb"}
	maps.Copy(fields, changes)
	for k, v := range changes {
		if v == nil {
			delete(fields, k)
		}
	}
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := testManager(map[string]document{u.path: {contentType: "application/json", body: string(b)}})
	return m.GetClient(t.Context(), id)
}

// A client can't present someone else's site as its own.
func TestClientURIBelongsToClientID(t *testing.T) {
	const id = "https://app.dev/oauth/client.json"
	const invalid, origin, parent = "client_uri hostname is invalid", "client_uri must have the same origin as the client_id", "client_uri must be a parent URL of the client_id"
	for uri, want := range map[string]string{
		"https://app.dev":                          "",
		"https://app.dev/":                         "",
		"https://APP.dev:443/":                     "",
		"https://app.dev/?utm=1":                   "",
		"https://app.dev/oauth":                    "",
		"https://app.dev/oauth/":                   "",
		"https://app.dev/x/../oauth":               "",
		"https://app.dev/oauth/client.json":        "",
		"https://bank.com":                         origin,
		"https://sub.app.dev":                      origin,
		"https://app.dev.evil.dev":                 origin,
		"https://app.dev:8443":                     origin,
		"https://app.dev@evil.dev":                 origin,
		"http://127.0.0.1/":                        origin,
		"https://app.dev/oau":                      parent,
		"https://app.dev/about":                    parent,
		"https://app.dev/oauth/client.json/deeper": parent,
		"https://app.test":                         invalid,
	} {
		t.Run(uri, func(t *testing.T) {
			c, err := lookUp(t, id, map[string]any{"client_uri": uri})
			if want != "" {
				wantOAuthError(t, err, "invalid_client_metadata", want)
			} else if err != nil {
				t.Error(err)
			} else if c.Metadata.ClientURI != uri {
				t.Errorf("client_uri = %q", c.Metadata.ClientURI)
			}
		})
	}
}

// Pages fall back to the client_id's host when there is no name, so a missing
// name must not be filled in with anything the client chose.
func TestMissingClientNameStaysEmpty(t *testing.T) {
	c, err := lookUp(t, testClientID, map[string]any{"client_uri": "https://app.oauth-client.dev"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Metadata.ClientName != "" {
		t.Errorf("client_name = %q, want none", c.Metadata.ClientName)
	}
	if c, err = lookUp(t, testClientID, nil); err != nil || c.Metadata.ClientURI != "" {
		t.Errorf("client_uri = %q (%v), want none", c.Metadata.ClientURI, err)
	}
}
