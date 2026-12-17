package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/identity"
)

func TestDescribeRepo(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		// A document with more in it than atproto uses, and formatted.
		const format = `{
			"@context": ["https://www.w3.org/ns/did/v1", {"x": "https://example.com/x"}],
			"id": %q, "controller": "did:example:c", "alsoKnownAs": [%s],
			"verificationMethod": [{"id": "#k", "type": "JsonWebKey2020", "controller": "c", "publicKeyJwk": {"kty": "EC"}}],
			"service": [{"id": "#s", "type": "T", "serviceEndpoint": {"uri": "https://example.com"}, "more": 1}]
		}`
		// describe answers one request for the document, and no other.
		describe := func(t *testing.T, doc string) (int, string) {
			t.Helper()
			s.passport = identity.NewPassport(&http.Client{Transport: handleUpdateRoundTripper(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() != "https://plc.test/"+acct.Did {
					t.Errorf("request to %s", r.URL)
				}
				status := 200
				if doc == "" {
					status = 404
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(doc)), Header: http.Header{}}, nil
			})}, identity.NewMemCache(10), identity.WithPlcURL("https://plc.test"), identity.WithTXTLookup(func(_ context.Context, name string) ([]string, error) {
				t.Errorf("lookup of %s", name)
				return nil, errors.New("no network")
			}))
			w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.describeRepo?repo="+acct.Did, "", nil)
			return w.Code, strings.TrimSpace(w.Body.String())
		}
		check := func(t *testing.T, aliases, collections string, correct bool) {
			t.Helper()
			doc := fmt.Sprintf(format, acct.Did, aliases)
			whole := strings.NewReplacer("\n", "", "\t", "", ": ", ":", ", ", ",").Replace(doc)
			want := fmt.Sprintf(`{"did":%q,"handle":"alice.pds.test","didDoc":%s,"collections":%s,"handleIsCorrect":%t}`, acct.Did, whole, collections, correct)
			if code, got := describe(t, doc); code != 200 || got != want {
				t.Errorf("%d %s\nwant %s", code, got, want)
			}
		}

		check(t, `"at://alice.pds.test"`, `[]`, true)
		for i, nsid := range []string{"com.example.b", "com.example.a", "com.example.b", "com.example.ab"} {
			insertTestRecord(t, s, acct.Did, nsid, fmt.Sprint(i), map[string]any{"$type": nsid})
		}
		insertTestRecord(t, s, "did:plc:other", "com.example.other", "1", map[string]any{"$type": "com.example.other"})
		for aliases, correct := range map[string]bool{
			`"https://example.com","at://alice.pds.test","at://other.test"`: true,
			`"at://other.test","at://alice.pds.test"`:                       false,
			`"at://Alice.pds.test"`:                                         false,
			``:                                                              false,
		} {
			check(t, aliases, `["com.example.a","com.example.ab","com.example.b"]`, correct)
		}

		want := `{"error":"InvalidRequest","message":"Could not resolve DID: ` + acct.Did + `"}`
		if code, got := describe(t, ""); code != 400 || got != want {
			t.Errorf("without a document: %d %s, want %s", code, got, want)
		}
	})
}
