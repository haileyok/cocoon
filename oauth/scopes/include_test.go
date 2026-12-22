package scopes

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/haileyok/cocoon/internal/lexschema"
)

func includedFromJSON(t *testing.T, include, permissions string) []string {
	t.Helper()
	inc, err := Parse(include)
	if err != nil {
		t.Fatal(err)
	}
	var set lexschema.SchemaPermissionSet
	if err := json.Unmarshal([]byte(`{"type":"permission-set","permissions":`+permissions+`}`), &set); err != nil {
		t.Fatal(err)
	}
	return IncludedScopes(inc, &set)
}

// Cases ported from the reference's include-scope.test.ts, plus the ways a set
// could reach outside its own namespace.
func TestIncludedScopes(t *testing.T) {
	const cal = "include:com.example.calendar.auth"
	for _, tc := range []struct {
		name, include, perms string
		want                 []string
	}{
		{"repo in namespace", cal,
			`[{"type":"permission","resource":"repo","collection":["com.example.calendar.event"]}]`,
			[]string{"repo:com.example.calendar.event"}},
		{"repo with actions", cal,
			`[{"type":"permission","resource":"repo","collection":["com.example.calendar.event","com.example.calendar.rsvp"],"action":["create","delete"]}]`,
			[]string{"repo:com.example.calendar.event?action=create", "repo:com.example.calendar.event?action=delete", "repo:com.example.calendar.rsvp?action=create", "repo:com.example.calendar.rsvp?action=delete"}},
		{"repo wildcard", cal,
			`[{"type":"permission","resource":"repo","collection":["*"]}]`, nil},
		{"repo wildcard among others", cal,
			`[{"type":"permission","resource":"repo","collection":["com.example.calendar.event","*"]}]`, nil},
		{"repo other namespace", cal,
			`[{"type":"permission","resource":"repo","collection":["app.bsky.feed.post"]}]`, nil},
		{"repo one name outside drops the permission", cal,
			`[{"type":"permission","resource":"repo","collection":["com.example.calendar.event","app.bsky.feed.post"]}]`, nil},
		{"repo sibling authority", cal,
			`[{"type":"permission","resource":"repo","collection":["com.example.other.event"]}]`, nil},
		{"repo the authority itself", cal,
			`[{"type":"permission","resource":"repo","collection":["com.example.calendar"]}]`, nil},
		{"repo invalid action", cal,
			`[{"type":"permission","resource":"repo","collection":["com.example.calendar.event"],"action":["all"]}]`, nil},
		{"repo empty action list", cal,
			`[{"type":"permission","resource":"repo","collection":["com.example.calendar.event"],"action":[]}]`, nil},
		{"repo missing collection", cal,
			`[{"type":"permission","resource":"repo"}]`, nil},
		{"repo extra key", cal,
			`[{"type":"permission","resource":"repo","collection":["com.example.calendar.event"],"aud":"*"}]`, nil},
		{"rpc wildcard aud", cal,
			`[{"type":"permission","resource":"rpc","aud":"*","lxm":["com.example.calendar.listEvents"]}]`,
			[]string{"rpc:com.example.calendar.listEvents?aud=*"}},
		{"rpc specific aud", cal,
			`[{"type":"permission","resource":"rpc","aud":"did:web:example.com#foo","lxm":["com.example.calendar.listEvents"]}]`, nil},
		{"rpc missing aud", cal,
			`[{"type":"permission","resource":"rpc","lxm":["com.example.calendar.listEvents"]}]`, nil},
		{"rpc missing lxm", cal,
			`[{"type":"permission","resource":"rpc","aud":"*"}]`, nil},
		{"rpc other namespace", cal,
			`[{"type":"permission","resource":"rpc","aud":"*","lxm":["com.atproto.moderation.createReport"]}]`, nil},
		{"rpc wildcard lxm", cal,
			`[{"type":"permission","resource":"rpc","aud":"did:web:example.com#foo","lxm":["*"]}]`, nil},
		{"rpc inherits aud", cal + "?aud=did:web:example.com%23foo",
			`[{"type":"permission","resource":"rpc","inheritAud":true,"lxm":["com.example.calendar.listEvents"]}]`,
			[]string{"rpc:com.example.calendar.listEvents?aud=did:web:example.com%23foo"}},
		{"rpc inherits unspecified aud", cal,
			`[{"type":"permission","resource":"rpc","inheritAud":true,"lxm":["com.example.calendar.listEvents"]}]`, nil},
		{"rpc inheritAud and aud", cal + "?aud=did:web:example.com%23bar",
			`[{"type":"permission","resource":"rpc","inheritAud":true,"aud":"did:web:example.com#foo","lxm":["com.example.calendar.listEvents"]}]`, nil},
		{"rpc inheritAud and wildcard aud", cal + "?aud=did:web:example.com%23bar",
			`[{"type":"permission","resource":"rpc","inheritAud":true,"aud":"*","lxm":["com.example.calendar.listEvents"]}]`, nil},
		{"repo sibling prefix", "include:com.evilapp.auth",
			`[{"type":"permission","resource":"repo","collection":["com.evilappx.thing"]}]`, nil},
		{"rpc sibling prefix", "include:com.evilapp.auth",
			`[{"type":"permission","resource":"rpc","aud":"*","lxm":["com.evilappx.getThing"]}]`, nil},
		{"other resources", cal,
			`[{"type":"permission","resource":"account","attr":"email"},{"type":"permission","resource":"identity","attr":"*"},{"type":"permission","resource":"blob","accept":["*/*"]}]`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := includedFromJSON(t, tc.include, tc.perms)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			for _, s := range got {
				if _, err := Parse(s); err != nil {
					t.Fatalf("emitted unparseable scope %q: %v", s, err)
				}
			}
		})
	}
}

// The reference's include: parser takes aud only as a DID with a fragment, so
// PAR rejects any other.
func TestParseIncludeAud(t *testing.T) {
	for raw, ok := range map[string]bool{
		"include:com.example.calendar.auth":                                                         true,
		"include:com.example.calendar.auth?aud=did:web:example.com%23svc":                           true,
		"include:com.example.calendar.auth?aud=did:web:example.com#svc":                             true,
		"include:com.example.calendar.auth?aud=did:web:example.com":                                 false,
		"include:com.example.calendar.auth?aud=did:web:example.com%23":                              false,
		"include:com.example.calendar.auth?aud=did:web:example.com%23a&aud=did:web:example.com%23a": false,
		"include:com.example.calendar.auth?foo=bar":                                                 false,
		"include:com.example.calendar.auth?aud=did:web:example.com%23a&foo=bar":                     false,
		"include:com.example.calendar.auth?aud=":                                                    false,
		"include:com.example.calendar.auth?aud=*":                                                   false,
		"include:com.example.calendar.auth?aud=https://example.com%23svc":                           false,
	} {
		if _, err := Parse(raw); (err == nil) != ok {
			t.Errorf("Parse(%q) error = %v, want ok=%v", raw, err, ok)
		}
	}
}
