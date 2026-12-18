package client

import (
	"errors"
	"strings"
	"testing"
)

// Which keys count, and which one a header names, is as in the reference (jwk.ts
// jwkPubSchema, and jose's LocalJWKSet).
func TestSelectKey(t *testing.T) {
	const ec = `"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"`
	const good = `{` + ec + `,"kid":"k1"}`
	for _, tt := range []struct {
		name, keys string
		want       error
	}{
		{"plain", good, nil},
		{"unknown kty beside it", `{"kty":"FOO","kid":"z"},` + good, nil},
		{"post-quantum key beside it", `{"kty":"AKP","alg":"ML-DSA-44","kid":"z","pub":"AAAA"},` + good, nil},
		{"junk beside it", `1,null,"x",{},[],` + good, nil},
		{"same kid, other alg", `{"kty":"EC","crv":"P-384","x":"AA","y":"AA","kid":"k1"},` + good, nil},
		{"use sig, key_ops verify", `{` + ec + `,"kid":"k1","use":"sig","key_ops":["verify"]}`, nil},
		{"revoked, well-formed", `{` + ec + `,"kid":"k1","revoked":{"revoked_at":1700000000,"reason":"superseded"}}`, nil},
		{"exp passed", `{` + ec + `,"kid":"k1","exp":1}`, nil},

		{"revoked, malformed", `{` + ec + `,"kid":"k1","revoked":true}`, ErrNoKey},
		{"unknown kty only", `{"kty":"FOO","kid":"k1"}`, ErrNoKey},
		{"none", ``, ErrNoKey},
		{"no kid", `{` + ec + `}`, ErrNoKey},
		{"other kid", `{` + ec + `,"kid":"k2"}`, ErrNoKey},
		{"use enc", `{` + ec + `,"kid":"k1","use":"enc"}`, ErrNoKey},
		{"other alg", `{` + ec + `,"kid":"k1","alg":"ES384"}`, ErrNoKey},
		{"alg of another kty", `{` + ec + `,"kid":"k1","alg":"RS256"}`, ErrNoKey},
		{"key_ops encrypt", `{` + ec + `,"kid":"k1","key_ops":["encrypt"]}`, ErrNoKey},
		{"key_ops sign", `{` + ec + `,"kid":"k1","key_ops":["sign"]}`, ErrNoKey},
		{"key_ops empty", `{` + ec + `,"kid":"k1","key_ops":[]}`, ErrNoKey},
		{"key_ops repeated", `{` + ec + `,"kid":"k1","key_ops":["verify","verify"]}`, ErrNoKey},
		{"key_ops against use", `{` + ec + `,"kid":"k1","use":"sig","key_ops":["verify","encrypt"]}`, ErrNoKey},
		{"private", `{` + ec + `,"kid":"k1","d":"AAAA"}`, ErrNoKey},
		{"private, null", `{` + ec + `,"kid":"k1","d":null}`, ErrNoKey},
		{"no y", `{"kty":"EC","crv":"P-256","x":"AA","kid":"k1"}`, ErrNoKey},
		{"symmetric", `{"kty":"oct","k":"AAAA","kid":"k1"}`, ErrNoKey},
		{"two that match", good + `,` + good, ErrManyKeys},
	} {
		t.Run(tt.name, func(t *testing.T) {
			keys, err := parseJWKS([]byte(`{"keys":[` + tt.keys + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			kid := "k1"
			if key, err := SelectKey(keys, "ES256", &kid); !errors.Is(err, tt.want) {
				t.Errorf("key %v, err = %v, want %v", key, err, tt.want)
			}
		})
	}

	keys, _ := parseJWKS([]byte(`{"keys":[` + good + `]}`))
	if _, err := SelectKey(keys, "ES256", nil); err != nil {
		t.Errorf("no kid in the header: %v", err)
	}
	for _, alg := range []string{"", "none", "HS256"} {
		if _, err := SelectKey(keys, alg, nil); !errors.Is(err, ErrKeySetAlg) {
			t.Errorf("alg %q: err = %v", alg, err)
		}
	}
}

// Keys are cached by where they are, so that a client that moves them is not
// held to the old ones.
func TestKeysFollowJWKSURI(t *testing.T) {
	site := map[string]document{
		"/client-metadata.json": {contentType: "application/json", body: confidentialClient},
		"/jwks.json":            {contentType: "application/json", body: oneKey},
		"/new.json":             {contentType: "application/json", body: strings.Replace(oneKey, "k1", "k2", 1)},
	}
	m, requests := testManager(site)
	get := func() any {
		t.Helper()
		c, err := m.GetClient(t.Context(), testClientID)
		if err != nil {
			t.Fatal(err)
		}
		return c.Keys[0]["kid"]
	}
	if kid := get(); kid != "k1" || get() != "k1" {
		t.Errorf("kid = %v", kid)
	}
	if n := len(*requests); n != 2 {
		t.Errorf("%d requests, want the second lookup cached", n)
	}
	site["/client-metadata.json"] = document{contentType: "application/json", body: strings.Replace(confidentialClient, "/jwks.json", "/new.json", 1)}
	m.metadata.asked.Remove(testClientID)
	if kid := get(); kid != "k2" {
		t.Errorf("kid = %v after jwks_uri changed, want k2", kid)
	}
}
