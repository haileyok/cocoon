package client

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"

	"github.com/haileyok/cocoon/oauth/jws"
)

// Key is a public key in a client's JWKS, as the JWK the client published.
type Key map[string]any

// Why no key of a client's fits a signature, as jose words it.
var (
	ErrKeySetAlg = errors.New(`Unsupported "alg" value for a JSON Web Key Set`)
	ErrNoKey     = errors.New("no applicable key found in the JSON Web Key Set")
	ErrManyKeys  = errors.New("multiple matching keys found in the JSON Web Key Set")
)

// SelectKey finds the key a JWT with this header was signed with, by jose's rules.
// kid is nil if the header has none.
func SelectKey(keys []Key, alg string, kid *string) (Key, error) {
	kty := map[string]string{"RS": "RSA", "PS": "RSA", "ES": "EC", "Ed": "OKP"}[alg[:min(2, len(alg))]]
	if kty == "" {
		return nil, ErrKeySetAlg
	}
	var found []Key
	for _, k := range keys {
		ops, hasOps := k["key_ops"].([]any)
		keyAlg, hasAlg := k["alg"].(string)
		use, hasUse := k["use"].(string)
		curve, isEC := jws.Curves[alg]
		if k["kty"] == kty && (kid == nil || k["kid"] == *kid) && (!hasAlg || keyAlg == alg) && (!hasUse || use == "sig") &&
			(!hasOps || slices.Contains(ops, any("verify"))) && (!isEC || k["crv"] == curve) {
			found = append(found, k)
		}
	}
	switch len(found) {
	case 0:
		return nil, ErrNoKey
	case 1:
		return found[0], nil
	}
	return nil, ErrManyKeys
}

var jwksFields = []field{{name: "keys", rule: arrayOf(func(string, any) []issue { return nil }, 0), required: true}}

// parseJWKS reads the document at a jwks_uri.
func parseJWKS(b []byte) ([]Key, error) {
	var doc any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, &documentError{reason: "Unable to parse response as JSON", cause: err}
	}
	fields, issues := checkObject(doc, jwksFields)
	if err := schemaError(issues); err != nil {
		return nil, err
	}
	return usableKeys(fields["keys"].([]any)), nil
}

// usableKeys drops the keys jwkPubSchema has no use for, as RFC 7517 §5 asks: one
// new kind of key must not take the client's other keys down with it.
//
// A key with a well-formed "revoked" member is not dropped. The reference reads
// the member and then goes on to accept the key.
func usableKeys(jwks []any) []Key {
	keys := []Key{}
	for _, v := range jwks {
		if isPublicJWK(v) {
			keys = append(keys, v.(map[string]any))
		}
	}
	return keys
}

var (
	anyInteger = rule(func(path string, v any) []issue {
		if f, ok := v.(float64); !ok || f != float64(int64(f)) {
			return []issue{{path, "Expected integer"}}
		}
		return nil
	})
	absoluteURL = stringWith(func(s string) []string {
		if u, err := url.Parse(s); err != nil || u.Scheme == "" {
			return []string{"Invalid url"}
		}
		return nil
	})
	jwkRevoked = rule(func(_ string, v any) []issue {
		_, issues := checkObject(v, []field{{name: "revoked_at", rule: anyInteger, required: true}, {name: "reason", rule: anyString}})
		return issues
	})

	jwkFields = []field{
		{name: "kid", rule: nonEmptyString, required: true},
		{name: "use", rule: oneOf("sig", "enc")},
		// The private operations are in the schema too, but not for a public key.
		{name: "key_ops", rule: arrayOf(oneOf("verify", "encrypt", "wrapKey"), 1)},
		{name: "x5c", rule: arrayOf(anyString, 0)},
		{name: "x5t", rule: nonEmptyString},
		{name: "x5t#S256", rule: nonEmptyString},
		{name: "x5u", rule: absoluteURL},
		{name: "ext", rule: anyBool},
		{name: "iat", rule: anyInteger},
		{name: "exp", rule: anyInteger},
		{name: "nbf", rule: anyInteger},
		{name: "revoked", rule: jwkRevoked},
	}
	jwkPrivateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

	rsaFields       = []field{{name: "alg", rule: oneOf("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")}, {name: "n", rule: nonEmptyString, required: true}, {name: "e", rule: nonEmptyString, required: true}}
	ecFields        = []field{{name: "alg", rule: oneOf("ES256", "ES384", "ES512")}, {name: "crv", rule: oneOf("P-256", "P-384", "P-521"), required: true}, {name: "x", rule: nonEmptyString, required: true}, {name: "y", rule: nonEmptyString, required: true}}
	secp256k1Fields = []field{{name: "alg", rule: oneOf("ES256K")}, {name: "x", rule: nonEmptyString, required: true}, {name: "y", rule: nonEmptyString, required: true}}
	okpFields       = []field{{name: "alg", rule: oneOf("EdDSA")}, {name: "crv", rule: oneOf("Ed25519", "Ed448"), required: true}, {name: "x", rule: nonEmptyString, required: true}}
)

// isPublicJWK reports whether jwkPubSchema accepts v.
func isPublicJWK(v any) bool {
	k, ok := v.(map[string]any)
	if !ok {
		return false
	}
	var fields []field
	switch k["kty"] {
	case "RSA":
		fields = rsaFields
	case "EC":
		fields = ecFields
		if k["crv"] == "secp256k1" {
			fields = secp256k1Fields
		}
	case "OKP":
		fields = okpFields
	default:
		return false
	}
	if slices.ContainsFunc(jwkPrivateMembers, func(name string) bool { _, ok := k[name]; return ok }) {
		return false
	}
	if _, issues := checkObject(k, slices.Concat(fields, jwkFields)); len(issues) > 0 {
		return false
	}

	ops, _ := k["key_ops"].([]any)
	var names []string
	for _, op := range ops {
		names = append(names, op.(string))
	}
	switch {
	case firstDuplicate(names) != "":
		return false
	case k["use"] == "sig":
		return !slices.Contains(names, "encrypt") && !slices.Contains(names, "wrapKey")
	case k["use"] == "enc":
		return !slices.Contains(names, "verify")
	}
	return true
}
