package client

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The checks here are the reference's oauthClientMetadataSchema and jwkPubSchema.
// They run on decoded JSON rather than on a struct, because a missing field, a
// null and a value of the wrong type are three different things, and because
// encoding/json also fills struct fields from names in another case.

// issue is one thing wrong with a document, worded as zod words it.
type issue struct{ path, message string }

// rule checks the value at path.
type rule func(path string, v any) []issue

type field struct {
	name     string
	rule     rule
	required bool
	// value is what a missing field stands for, if anything.
	value any
}

// checkObject checks v's fields, ignoring those not listed, and fills in defaults.
func checkObject(v any, fields []field) (map[string]any, []issue) {
	in, ok := v.(map[string]any)
	if !ok {
		return nil, []issue{{"", "Expected object, received " + typeName(v)}}
	}
	out := make(map[string]any, len(fields))
	var issues []issue
	for _, f := range fields {
		v, ok := in[f.name]
		switch {
		case ok:
			issues = append(issues, f.rule(f.name, v)...)
			out[f.name] = v
		case f.required:
			issues = append(issues, issue{f.name, "Required"})
		case f.value != nil:
			out[f.name] = f.value
		}
	}
	return out, issues
}

func typeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	}
	return "object"
}

// isA accepts any value of type T.
func isA[T any](name string) rule {
	return func(path string, v any) []issue {
		if _, ok := v.(T); !ok {
			return []issue{{path, "Expected " + name + ", received " + typeName(v)}}
		}
		return nil
	}
}

var anyString, anyBool, anyNumber = isA[string]("string"), isA[bool]("boolean"), isA[float64]("number")

// stringWith is a string that check finds nothing wrong with.
func stringWith(check func(string) []string) rule {
	return func(path string, v any) (issues []issue) {
		s, ok := v.(string)
		if !ok {
			return anyString(path, v)
		}
		for _, message := range check(s) {
			issues = append(issues, issue{path, message})
		}
		return issues
	}
}

func matching(re *regexp.Regexp, message string) rule {
	return stringWith(func(s string) []string {
		if !re.MatchString(s) {
			return []string{message}
		}
		return nil
	})
}

var nonEmptyString = matching(regexp.MustCompile(`(?s).`), "String must contain at least 1 character(s)")

func oneOf(values ...string) rule {
	expected := "'" + strings.Join(values, "' | '") + "'"
	return func(path string, v any) []issue {
		s, ok := v.(string)
		if !ok {
			return []issue{{path, "Expected " + expected + ", received " + typeName(v)}}
		}
		if !slices.Contains(values, s) {
			return []issue{{path, "Invalid enum value. Expected " + expected + ", received '" + s + "'"}}
		}
		return nil
	}
}

func arrayOf(item rule, min int) rule {
	return func(path string, v any) (issues []issue) {
		a, ok := v.([]any)
		if !ok {
			return []issue{{path, "Expected array, received " + typeName(v)}}
		}
		if len(a) < min {
			issues = append(issues, issue{path, fmt.Sprintf("Array must contain at least %d element(s)", min)})
		}
		for i, v := range a {
			issues = append(issues, item(path+"."+strconv.Itoa(i), v)...)
		}
		return issues
	}
}

// invalidURL is the issue for a URL that can't be parsed. The reference stops at
// the first one, and reports nothing else.
const invalidURL = "Invalid URL"

// checkHTTPSURI is httpsUriSchema.
func checkHTTPSURI(s string) []string {
	if !strings.HasPrefix(s, "https://") {
		return []string{`URL must use the "https:" protocol`}
	}
	u, err := parseWebURL(s)
	switch {
	case err != nil:
		return []string{invalidURL}
	case isLoopbackHost(u.host):
		return []string{"https: URL must not use a loopback host"}
	case u.isIP():
		return nil
	case !strings.Contains(u.host, "."):
		return []string{"Domain name must contain at least two segments"}
	case strings.HasSuffix(u.host, ".local"):
		return []string{`Domain name must not end with ".local"`}
	}
	return nil
}

// checkLoopbackURI is loopbackUriSchema.
func checkLoopbackURI(s string) []string {
	if !strings.HasPrefix(s, "http://") {
		return []string{`URL must use the "http:" protocol`}
	}
	u, err := parseWebURL(s)
	switch {
	case err != nil:
		return []string{invalidURL}
	case !isLoopbackHost(u.host):
		return []string{`URL must use "localhost", "127.0.0.1" or "[::1]" as hostname`}
	}
	return nil
}

// checkWebURI is webUriSchema: https, or http to this device for development.
func checkWebURI(s string) []string {
	switch {
	case strings.HasPrefix(s, "http://"):
		return checkLoopbackURI(s)
	case strings.HasPrefix(s, "https://"):
		return checkHTTPSURI(s)
	}
	return []string{`URL must use the "http:" or "https:" protocol`}
}

var privateUseURI = regexp.MustCompile(`^[^.:]+(\.[^.:]+)+:`)

// checkRedirectURI is oauthRedirectUriSchema.
func checkRedirectURI(s string) []string {
	switch {
	case strings.HasPrefix(s, "https:"):
		return checkHTTPSURI(s)
	case strings.HasPrefix(s, "http:"):
		return checkLoopbackRedirectURI(s)
	case privateUseURI.MatchString(s):
		return checkPrivateUseURI(s)
	}
	return []string{`URL must use the "https:" or "http:" protocol, or a private-use URI scheme (RFC 8252)`}
}

// checkLoopbackRedirectURI is loopbackRedirectURISchema. "localhost" can resolve to
// something else, so it takes an address.
func checkLoopbackRedirectURI(s string) []string {
	messages := checkLoopbackURI(s)
	if strings.HasPrefix(s, "http://localhost") {
		messages = append(messages, `Use of "localhost" hostname is not allowed (RFC 8252), use a loopback IP such as "127.0.0.1" instead`)
	}
	return messages
}

var uriScheme = regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`)

// privateUseScheme is the scheme of a private-use redirect URI, or empty.
func privateUseScheme(uri string) string {
	scheme, _, _ := strings.Cut(uri, ":")
	if !strings.Contains(scheme, ".") {
		return ""
	}
	return strings.ToLower(scheme)
}

// checkPrivateUseURI is privateUseUriSchema.
func checkPrivateUseURI(s string) (messages []string) {
	scheme := privateUseScheme(s)
	if !uriScheme.MatchString(scheme) {
		return []string{invalidURL}
	}
	if isLocalHostname(reverseDomain(scheme)) {
		messages = append(messages, "Private-use URI Scheme redirect URI must not be a local hostname")
	}
	if strings.HasPrefix(s[len(scheme)+1:], "//") {
		messages = append(messages, "Private-Use URI Scheme must be in the form <scheme>:/{path} (notice the single slash!) as per RFC 8252")
	}
	return messages
}

func checkEmail(s string) []string {
	if strings.HasPrefix(s, ".") || strings.Contains(s, "..") || !email.MatchString(s) {
		return []string{"Invalid email"}
	}
	return nil
}

var (
	email      = regexp.MustCompile(`(?i)^([A-Z0-9_'+\-.]*)[A-Z0-9_+-]@([A-Z0-9][A-Z0-9\-]*\.)+[A-Z]{2,}$`)
	oauthScope = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+( [\x21\x23-\x5B\x5D-\x7E]+)*$`)
)

// metadataFields is oauthClientMetadataSchema, in its order.
var metadataFields = []field{
	{name: "redirect_uris", rule: arrayOf(stringWith(checkRedirectURI), 1), required: true},
	{name: "response_types", rule: arrayOf(oneOf("code", "token", "none", "code id_token token", "code id_token", "code token", "id_token token", "id_token"), 1), value: []any{"code"}},
	{name: "grant_types", rule: arrayOf(oneOf("authorization_code", "implicit", "refresh_token", "password", "client_credentials", "urn:ietf:params:oauth:grant-type:jwt-bearer", "urn:ietf:params:oauth:grant-type:saml2-bearer"), 1), value: []any{"authorization_code"}},
	{name: "scope", rule: matching(oauthScope, "Invalid OAuth scope")},
	{name: "token_endpoint_auth_method", rule: oneOf("client_secret_basic", "client_secret_jwt", "client_secret_post", "none", "private_key_jwt", "self_signed_tls_client_auth", "tls_client_auth"), value: "client_secret_basic"},
	{name: "token_endpoint_auth_signing_alg", rule: anyString},
	{name: "userinfo_signed_response_alg", rule: anyString},
	{name: "userinfo_encrypted_response_alg", rule: anyString},
	{name: "jwks_uri", rule: stringWith(checkWebURI)},
	{name: "jwks", rule: checkJWKS},
	{name: "application_type", rule: oneOf("web", "native"), value: "web"},
	{name: "subject_type", rule: oneOf("public", "pairwise"), value: "public"},
	{name: "request_object_signing_alg", rule: anyString},
	{name: "id_token_signed_response_alg", rule: anyString},
	{name: "authorization_signed_response_alg", rule: anyString},
	{name: "authorization_encrypted_response_enc", rule: oneOf("A128CBC-HS256")},
	{name: "authorization_encrypted_response_alg", rule: anyString},
	{name: "client_id", rule: nonEmptyString},
	{name: "client_name", rule: anyString},
	{name: "client_uri", rule: stringWith(checkWebURI)},
	{name: "policy_uri", rule: stringWith(checkWebURI)},
	{name: "tos_uri", rule: stringWith(checkWebURI)},
	{name: "logo_uri", rule: stringWith(checkWebURI)},
	{name: "default_max_age", rule: anyNumber},
	{name: "require_auth_time", rule: anyBool},
	{name: "contacts", rule: arrayOf(stringWith(checkEmail), 0)},
	{name: "tls_client_certificate_bound_access_tokens", rule: anyBool},
	{name: "dpop_bound_access_tokens", rule: anyBool},
	{name: "authorization_details_types", rule: arrayOf(anyString, 0)},
}

func checkJWKS(path string, v any) []issue {
	_, issues := checkObject(v, jwksFields)
	for i := range issues {
		issues[i].path = strings.TrimSuffix(path+"."+issues[i].path, ".")
	}
	return issues
}

// schemaError reports issues as the reference does, or is nil if there are none.
func schemaError(issues []issue) error {
	if len(issues) == 0 {
		return nil
	}
	var text strings.Builder
	for _, i := range issues {
		if i.message == invalidURL {
			return &documentError{reason: invalidURL}
		}
		if text.Len() > maxErrorText {
			continue // more is never said, see unobtainable
		}
		of := ""
		if i.path != "" {
			of = ` of "` + i.path + `"`
		}
		if text.Len() > 0 {
			text.WriteByte(' ')
		}
		text.WriteString("Validation" + of + " failed with error: " + i.message)
	}
	return &documentError{reason: text.String()}
}
