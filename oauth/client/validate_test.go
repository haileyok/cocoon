package client

import (
	"encoding/json"
	"maps"
	"strings"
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

// Any app on a device can claim a private-use scheme, so a client may only use
// the one that its client_id's host gives it.
func TestPrivateUseSchemeBelongsToClientID(t *testing.T) {
	const id = "https://app.example.dev/oauth/client.json"
	const notOwn = "Private-Use URI Scheme redirect URI, for discoverable client metadata, must be the fully qualified domain name (FQDN) of the client_id, in reverse order (dev.example.app:)"
	for uri, want := range map[string]string{
		"dev.example.app:/callback":   "",
		"dev.example.app:/":           "",
		"Dev.Example.App:/callback":   "",
		"com.bank.app:/callback":      notOwn,
		"dev.example:/callback":       notOwn,
		"dev.example.app.x:/callback": notOwn,
		"app.example.dev:/callback":   notOwn,
		"dev.example.app2:/callback":  notOwn,
		"dev.example.other:/callback": notOwn,
	} {
		t.Run(uri, func(t *testing.T) {
			_, err := lookUp(t, id, map[string]any{"application_type": "native", "redirect_uris": []string{"https://app.example.dev/cb", uri}})
			if want != "" {
				wantOAuthError(t, err, "invalid_redirect_uri", want)
			} else if err != nil {
				t.Error(err)
			}
		})
	}
}

// Metadata the reference accepts has to work here too.
func TestAcceptedMetadata(t *testing.T) {
	for name, changes := range map[string]map[string]any{
		"no response_types or grant_types":  {"response_types": nil, "grant_types": nil, "application_type": nil},
		"tls binding off":                   {"tls_client_certificate_bound_access_tokens": false},
		"other fields":                      {"software_id": "x", "contacts": []string{"a@app.dev"}, "require_auth_time": true, "request_object_signing_alg": "none"},
		"extra response type":               {"response_types": []string{"code", "none"}},
		"refresh_token":                     {"grant_types": []string{"refresh_token", "authorization_code"}},
		"web URIs":                          {"logo_uri": "https://cdn.other.dev/logo.png", "tos_uri": "http://localhost:3000/tos", "policy_uri": "https://app.dev/p?q=1#r"},
		"loopback redirect of a native app": {"application_type": "native", "redirect_uris": []string{"http://[::1]/cb", "http://127.0.0.1:8080/cb"}},
		"https redirect of a native app":    {"application_type": "native"},
		"redirect to another site":          {"redirect_uris": []string{"https://elsewhere.dev/cb", "https://203.0.113.7/cb"}},
		"authorization_encrypted_..._alg":   {"authorization_encrypted_response_alg": "RSA-OAEP"},
		"keys of a public client":           {"jwks": map[string]any{"keys": []any{}}},
		"a key of an unknown type": {"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_signing_alg": "ES256",
			"jwks": json.RawMessage(strings.Replace(oneKey, "[", `[{"kty":"AKP","alg":"ML-DSA-44","kid":"new","pub":"AAAA"},`, 1))},
		"empty list of authorization details": {"authorization_details_types": []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := lookUp(t, testClientID, changes)
			if err != nil {
				t.Fatal(err)
			}
			if m := c.Metadata; len(m.ResponseTypes) == 0 || len(m.GrantTypes) == 0 || m.ApplicationType == "" {
				t.Errorf("defaults missing: %+v", m)
			}
		})
	}
}

// Refusals use the reference's code and text.
func TestRefusedMetadata(t *testing.T) {
	const jwks, uri = "jwks", "https://app.oauth-client.dev/jwks.json"
	for _, tt := range []struct {
		name        string
		changes     map[string]any
		code        string // invalid_client_metadata if empty
		description string
	}{
		{"jwks and jwks_uri", map[string]any{jwks: map[string]any{"keys": []any{}}, "jwks_uri": uri}, "", "jwks_uri and jwks are mutually exclusive"},
		{"tls binding on", map[string]any{"tls_client_certificate_bound_access_tokens": true}, "", "Mutual-TLS bound access tokens are not supported"},
		{"default_max_age", map[string]any{"default_max_age": 60}, "", `Unsupported "default_max_age" parameter`},
		{"userinfo_encrypted_response_alg", map[string]any{"userinfo_encrypted_response_alg": "x"}, "", `Unsupported "userinfo_encrypted_response_alg" parameter`},
		{"encrypted response", map[string]any{"authorization_encrypted_response_enc": "A128CBC-HS256"}, "", "Encrypted authorization response is not supported"},
		{"authorization details", map[string]any{"authorization_details_types": []string{"x"}}, "", "authorization_details_types are not supported"},
		{"pairwise", map[string]any{"subject_type": "pairwise"}, "", `Only "public" subject_type is supported`},
		{"no scope", map[string]any{"scope": nil}, "", "Missing scope property"},
		{"scope without atproto", map[string]any{"scope": "openid"}, "", `Missing "atproto" scope`},
		{"repeated scope", map[string]any{"scope": "atproto openid openid"}, "", `Duplicate scope "openid"`},
		{"repeated grant type", map[string]any{"grant_types": []string{"authorization_code", "authorization_code"}}, "", `Duplicate grant type "authorization_code"`},
		{"implicit", map[string]any{"grant_types": []string{"authorization_code", "implicit"}}, "", `Grant type "implicit" is not allowed`},
		{"password", map[string]any{"grant_types": []string{"authorization_code", "password"}}, "", `Grant type "password" is not supported`},
		{"refresh_token only", map[string]any{"grant_types": []string{"refresh_token"}}, "", `The "code" response type requires that "grant_types" contains "authorization_code"`},
		{"response type none", map[string]any{"response_types": []string{"none"}}, "", `response_types must include "code"`},
		{"not dpop bound", map[string]any{"dpop_bound_access_tokens": nil}, "", `"dpop_bound_access_tokens" must be true`},
		{"another client", map[string]any{"client_id": "https://other.dev/c.json"}, "", "client_id does not match"},
		{"no client_id", map[string]any{"client_id": nil}, "", "client_id is required for discoverable clients"},
		{"no auth method", map[string]any{"token_endpoint_auth_method": nil}, "", `Unsupported client authentication method "client_secret_basic". Make sure "token_endpoint_auth_method" is set to one of: "none", "private_key_jwt"`},
		{"signing alg without a key", map[string]any{"token_endpoint_auth_signing_alg": "ES256"}, "", `token_endpoint_auth_method "none" must not have token_endpoint_auth_signing_alg`},
		{"no keys", map[string]any{"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_signing_alg": "ES256"}, "", "private_key_jwt auth method requires jwks or jwks_uri"},
		{"native with a key", map[string]any{"application_type": "native", "token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_signing_alg": "ES256", "jwks_uri": uri}, "", `Native clients must authenticate using "none" method`},

		{"http logo", map[string]any{"logo_uri": "http://app.dev/logo.png"}, "", noMetadata + `Validation of "logo_uri" failed with error: URL must use "localhost", "127.0.0.1" or "[::1]" as hostname`},
		{"javascript tos", map[string]any{"tos_uri": "javascript:alert(1)"}, "", noMetadata + `Validation of "tos_uri" failed with error: URL must use the "http:" or "https:" protocol`},
		{"empty client_uri", map[string]any{"client_uri": ""}, "", noMetadata + `Validation of "client_uri" failed with error: URL must use the "http:" or "https:" protocol`},
		{"unparsable policy", map[string]any{"policy_uri": "https://a b.dev/"}, "", noMetadata + "Invalid URL"},
		{"no redirect_uris", map[string]any{"redirect_uris": nil}, "", noMetadata + `Validation of "redirect_uris" failed with error: Required`},
		{"empty redirect_uris", map[string]any{"redirect_uris": []string{}}, "", noMetadata + `Validation of "redirect_uris" failed with error: Array must contain at least 1 element(s)`},
		{"null name", map[string]any{"client_name": json.RawMessage("null")}, "", noMetadata + `Validation of "client_name" failed with error: Expected string, received null`},
		{"bad types", map[string]any{"client_name": 1, "scope": "a  b", "contacts": []string{"nobody"}}, "", noMetadata + `Validation of "scope" failed with error: Invalid OAuth scope Validation of "client_name" failed with error: Expected string, received number Validation of "contacts.0" failed with error: Invalid email`},
		{"unknown application type", map[string]any{"application_type": "spa"}, "", noMetadata + `Validation of "application_type" failed with error: Invalid enum value. Expected 'web' | 'native', received 'spa'`},
		{"jwks that is a string", map[string]any{jwks: "x"}, "", noMetadata + `Validation of "jwks" failed with error: Expected object, received string`},
		{"jwks without keys", map[string]any{jwks: map[string]any{}}, "", noMetadata + `Validation of "jwks.keys" failed with error: Required`},
		{"localhost redirect", map[string]any{"application_type": "native", "redirect_uris": []string{"http://localhost/cb"}}, "", noMetadata + `Validation of "redirect_uris.0" failed with error: Use of "localhost" hostname is not allowed (RFC 8252), use a loopback IP such as "127.0.0.1" instead`},
		{"http redirect", map[string]any{"redirect_uris": []string{"http://app.dev/cb"}}, "", noMetadata + `Validation of "redirect_uris.0" failed with error: URL must use "localhost", "127.0.0.1" or "[::1]" as hostname`},
		{"custom scheme", map[string]any{"redirect_uris": []string{"myapp:/cb"}}, "", noMetadata + `Validation of "redirect_uris.0" failed with error: URL must use the "https:" or "http:" protocol, or a private-use URI scheme (RFC 8252)`},
		{"private-use with two slashes", map[string]any{"application_type": "native", "redirect_uris": []string{"dev.oauth-client.app://cb"}}, "", noMetadata + `Validation of "redirect_uris.0" failed with error: Private-Use URI Scheme must be in the form <scheme>:/{path} (notice the single slash!) as per RFC 8252`},

		{"loopback redirect of a web app", map[string]any{"redirect_uris": []string{"http://127.0.0.1/cb"}}, "invalid_redirect_uri", "Loopback redirect URIs are only allowed for native apps"},
		{"private-use scheme of a web app", map[string]any{"redirect_uris": []string{"dev.oauth-client.app:/cb"}}, "invalid_redirect_uri", "Private-Use URI Scheme redirect URI are only allowed for native apps"},
		{"redirect to a local name", map[string]any{"redirect_uris": []string{"https://app.test/cb"}}, "invalid_redirect_uri", `Redirect URI "https://app.test/cb"'s domain name must not be a local hostname`},
		{"redirect with credentials", map[string]any{"redirect_uris": []string{"https://u:p@app.dev/cb"}}, "invalid_redirect_uri", "Redirect URI https://u:p@app.dev/cb must not contain credentials"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := lookUp(t, testClientID, tt.changes)
			if tt.code == "" {
				tt.code = "invalid_client_metadata"
			}
			wantOAuthError(t, err, tt.code, tt.description)
		})
	}
}

// encoding/json fills a struct from names in any case. A field the checks didn't
// see must not get in that way.
func TestMetadataNamesAreCaseSensitive(t *testing.T) {
	c, err := lookUp(t, testClientID, map[string]any{"Client_Name": "Sneaky", "LOGO_URI": "javascript:alert(1)", "Redirect_URIs": []string{"https://evil.dev/cb"}})
	if err != nil {
		t.Fatal(err)
	}
	if c.Metadata.ClientName != "" || c.Metadata.LogoURI != "" || c.IsRedirectURIAllowed("https://evil.dev/cb") {
		t.Errorf("unchecked fields were used: %+v", c.Metadata)
	}
}
