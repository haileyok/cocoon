package client

import (
	"encoding/json"
	"slices"
	"strings"
)

type Metadata struct {
	ClientID                    string        `json:"client_id"`
	ClientName                  string        `json:"client_name"`
	ClientURI                   string        `json:"client_uri"`
	LogoURI                     string        `json:"logo_uri"`
	TOSURI                      string        `json:"tos_uri"`
	PolicyURI                   string        `json:"policy_uri"`
	RedirectURIs                []string      `json:"redirect_uris"`
	GrantTypes                  []string      `json:"grant_types"`
	ResponseTypes               []string      `json:"response_types"`
	ApplicationType             string        `json:"application_type"`
	DpopBoundAccessTokens       bool          `json:"dpop_bound_access_tokens"`
	JWKSURI                     *string       `json:"jwks_uri,omitempty"`
	JWKS                        *MetadataJwks `json:"jwks,omitempty"`
	Scope                       string        `json:"scope"`
	TokenEndpointAuthMethod     string        `json:"token_endpoint_auth_method"`
	TokenEndpointAuthSigningAlg string        `json:"token_endpoint_auth_signing_alg"`
}

type MetadataJwks struct {
	Keys []Key `json:"keys"`
}

// parseMetadata checks the metadata document of the client clientID, as the
// reference does: its schema first, then validateClientMetadata, whose order and
// texts these are.
func parseMetadata(clientID string, b []byte) (*Metadata, error) {
	var doc any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, &documentError{reason: "Unable to parse response as JSON", cause: err}
	}
	fields, issues := checkObject(doc, metadataFields)
	if err := schemaError(issues); err != nil {
		return nil, err
	}

	if jwks, ok := fields["jwks"].(map[string]any); ok {
		fields["jwks"] = MetadataJwks{Keys: usableKeys(jwks["keys"].([]any))}
	}

	// fields has only names in the schema, spelled as there, so nothing that
	// wasn't checked gets into the struct.
	checked, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	var metadata Metadata
	if err := json.Unmarshal(checked, &metadata); err != nil {
		return nil, err
	}

	if metadata.JWKS != nil && metadata.JWKSURI != nil {
		return nil, invalidMetadata("jwks_uri and jwks are mutually exclusive")
	}
	for _, k := range []string{"default_max_age", "userinfo_signed_response_alg", "id_token_signed_response_alg", "userinfo_encrypted_response_alg"} {
		if _, ok := fields[k]; ok {
			return nil, invalidMetadata(`Unsupported "%s" parameter`, k)
		}
	}

	if metadata.ClientURI != "" {
		if u, err := parseWebURL(metadata.ClientURI); err != nil || isLocalHostname(u.host) {
			return nil, invalidMetadata("client_uri hostname is invalid")
		}
	}

	if metadata.Scope == "" {
		return nil, invalidMetadata("Missing scope property")
	}
	scopes := strings.Split(metadata.Scope, " ")
	if !slices.Contains(scopes, "atproto") {
		return nil, invalidMetadata(`Missing "atproto" scope`)
	}
	if scope := firstDuplicate(scopes); scope != "" {
		return nil, invalidMetadata(`Duplicate scope "%s"`, scope)
	}

	if grantType := firstDuplicate(metadata.GrantTypes); grantType != "" {
		return nil, invalidMetadata(`Duplicate grant type "%s"`, grantType)
	}
	for _, grantType := range metadata.GrantTypes {
		switch grantType {
		case "authorization_code", "refresh_token":
		case "implicit":
			return nil, invalidMetadata(`Grant type "%s" is not allowed`, grantType)
		default:
			return nil, invalidMetadata(`Grant type "%s" is not supported`, grantType)
		}
	}

	if metadata.ClientID != "" && metadata.ClientID != clientID {
		return nil, invalidMetadata("client_id does not match")
	}
	if fields["subject_type"] != "public" {
		return nil, invalidMetadata(`Only "public" subject_type is supported`)
	}

	switch metadata.TokenEndpointAuthMethod {
	case "none":
		if metadata.TokenEndpointAuthSigningAlg != "" {
			return nil, invalidMetadata(`token_endpoint_auth_method "none" must not have token_endpoint_auth_signing_alg`)
		}
	case "private_key_jwt":
		if metadata.JWKS == nil && metadata.JWKSURI == nil {
			return nil, invalidMetadata("private_key_jwt auth method requires jwks or jwks_uri")
		}
		if metadata.JWKS != nil && len(metadata.JWKS.Keys) == 0 {
			return nil, invalidMetadata("private_key_jwt auth method requires at least one key in jwks")
		}
		if metadata.TokenEndpointAuthSigningAlg == "" {
			return nil, invalidMetadata("Missing token_endpoint_auth_signing_alg client metadata")
		}
	default:
		return nil, invalidMetadata(`Unsupported client authentication method "%s". Make sure "token_endpoint_auth_method" is set to one of: "none", "private_key_jwt"`, metadata.TokenEndpointAuthMethod)
	}

	if _, ok := fields["authorization_encrypted_response_enc"]; ok {
		return nil, invalidMetadata("Encrypted authorization response is not supported")
	}
	if fields["tls_client_certificate_bound_access_tokens"] == true {
		return nil, invalidMetadata("Mutual-TLS bound access tokens are not supported")
	}
	if !metadata.DpopBoundAccessTokens {
		return nil, invalidMetadata(`"dpop_bound_access_tokens" must be true`)
	}
	if !slices.Contains(metadata.ResponseTypes, "code") {
		return nil, invalidMetadata(`response_types must include "code"`)
	}
	if !slices.Contains(metadata.GrantTypes, "authorization_code") {
		return nil, invalidMetadata(`The "code" response type requires that "grant_types" contains "authorization_code"`)
	}
	if types, _ := fields["authorization_details_types"].([]any); len(types) > 0 {
		return nil, invalidMetadata("authorization_details_types are not supported")
	}
	if metadata.ApplicationType == "native" && metadata.TokenEndpointAuthMethod != "none" {
		return nil, invalidMetadata(`Native clients must authenticate using "none" method`)
	}

	for _, uri := range metadata.RedirectURIs {
		if err := checkClientRedirectURI(&metadata, uri); err != nil {
			return nil, err
		}
	}
	return &metadata, nil
}

// checkClientRedirectURI applies the rules on redirect URIs that the schema
// doesn't cover: those that depend on the kind of client.
func checkClientRedirectURI(metadata *Metadata, uri string) error {
	if privateUseScheme(uri) != "" {
		if metadata.ApplicationType != "native" {
			return invalidRedirectURI("Private-Use URI Scheme redirect URI are only allowed for native apps")
		}
		return nil
	}
	u, err := parseWebURL(uri)
	switch {
	case err != nil:
		return invalidRedirectURI("Invalid redirect URI")
	case u.credentials != "":
		return invalidRedirectURI("Redirect URI %s must not contain credentials", uri)
	case isLoopbackHost(u.host) && metadata.ApplicationType != "native":
		return invalidRedirectURI("Loopback redirect URIs are only allowed for native apps")
	case u.scheme == "https" && isLocalHostname(u.host):
		return invalidRedirectURI(`Redirect URI "%s"'s domain name must not be a local hostname`, u.href())
	}
	return nil
}

// firstDuplicate is the first value that comes again later, or empty. A stranger
// chooses how many values there are, so it must not compare each with the rest.
func firstDuplicate(values []string) string {
	count := make(map[string]int, len(values))
	for _, v := range values {
		count[v]++
	}
	for _, v := range values {
		if count[v] > 1 {
			return v
		}
	}
	return ""
}

// isLoopbackHost takes a host as webURL has it, with brackets for IPv6.
func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "[::1]"
}

func isLocalHostname(hostname string) bool {
	labels := strings.Split(hostname, ".")
	switch strings.ToLower(labels[len(labels)-1]) {
	case "test", "local", "localhost", "invalid", "example":
		return true
	}
	return len(labels) < 2
}

func reverseDomain(domain string) string {
	labels := strings.Split(domain, ".")
	slices.Reverse(labels)
	return strings.Join(labels, ".")
}
