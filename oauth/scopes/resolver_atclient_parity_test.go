package scopes

// Differential test against indigo's atclient, which this request builder
// replaced. Delete with the rest of the indigo comparison tests once indigo
// leaves go.mod.

import (
	"context"
	"net/http"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atclient"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

func TestLexiconRecordRequestMatchesAtclient(t *testing.T) {
	ctx := context.Background()
	for _, endpoint := range []string{
		"https://pds.example.com",
		"https://pds.example.com/",
		"https://pds.example.com:8443",
		"http://127.0.0.1:2583",
		"https://pds.example.com/some/path?x=1#frag",
		"https://user:pass@pds.example.com",
		"https://[::1]:443",
		"pds.example.com",
		"https://",
		"",
		"://bad",
		"https://pds.example.com/%zz",
	} {
		did, nsid := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "com.example.foo.bar"
		ireq := atclient.NewAPIRequest(http.MethodGet, syntax.NSID("com.atproto.sync.getRecord"), nil)
		ireq.QueryParams.Set("collection", "com.atproto.lexicon.schema")
		ireq.QueryParams.Set("did", did)
		ireq.QueryParams.Set("rkey", nsid)
		ihttp, ierr := ireq.HTTPRequest(ctx, endpoint, atclient.NewAPIClient(endpoint).Headers)
		chttp, cerr := lexiconRecordRequest(ctx, endpoint, did, nsid)
		if (ierr == nil) != (cerr == nil) {
			t.Fatalf("%q: indigo err %v, cocoon err %v", endpoint, ierr, cerr)
		}
		if ierr != nil {
			if ierr.Error() != cerr.Error() {
				t.Errorf("%q: error text indigo %q, cocoon %q", endpoint, ierr, cerr)
			}
			continue
		}
		if ihttp.Method != chttp.Method || ihttp.URL.String() != chttp.URL.String() {
			t.Errorf("%q: indigo %s %s, cocoon %s %s", endpoint, ihttp.Method, ihttp.URL, chttp.Method, chttp.URL)
		}
		if len(ihttp.Header) != len(chttp.Header) {
			t.Errorf("%q: headers indigo %v, cocoon %v", endpoint, ihttp.Header, chttp.Header)
		}
		for k := range ihttp.Header {
			if ihttp.Header.Get(k) != chttp.Header.Get(k) {
				t.Errorf("%q: header %s indigo %q, cocoon %q", endpoint, k, ihttp.Header.Get(k), chttp.Header.Get(k))
			}
		}
	}
}
