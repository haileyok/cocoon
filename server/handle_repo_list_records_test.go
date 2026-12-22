package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/lexdata"
)

// listRecords orders records by rkey and pages with the last rkey as the cursor, as the reference PDS does,
// whatever order the records were written in.
func TestListRecordsOrdersByRkey(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "lister.pds.test")
	value, err := lexdata.EncodeCBOR(map[string]any{"$type": "com.example.note"})
	if err != nil {
		t.Fatal(err)
	}
	// written in the order b, c, a
	for i, rkey := range []string{"b", "c", "a"} {
		if err := s.db.Exec(context.Background(), "INSERT INTO records (did, nsid, rkey, cid, value, created_at) VALUES (?, ?, ?, ?, ?, ?)", nil,
			acct.Did, "com.example.note", rkey, "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm", value, string(rune('1'+i))).Error; err != nil {
			t.Fatal(err)
		}
	}

	list := func(query string) (int, []string, string) {
		c, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.repo.listRecords?repo="+url.QueryEscape(acct.Did)+"&collection=com.example.note"+query, "", nil)
		if err := s.handleListRecords(c); err != nil {
			t.Fatalf("listRecords: %v", err)
		}
		var res struct {
			Cursor  string
			Records []struct{ Uri string }
		}
		json.Unmarshal(rec.Body.Bytes(), &res)
		var rkeys []string
		for _, r := range res.Records {
			rkeys = append(rkeys, r.Uri[strings.LastIndex(r.Uri, "/")+1:])
		}
		return rec.Code, rkeys, res.Cursor
	}

	for _, tc := range []struct{ query, want, cursor string }{
		{"", "c,b,a", "a"},
		{"&reverse=true", "a,b,c", "c"},
		{"&limit=2", "c,b", "b"},
		{"&limit=2&cursor=b", "a", "a"},
		{"&reverse=true&cursor=a", "b,c", "c"},
	} {
		code, rkeys, cursor := list(tc.query)
		if code != http.StatusOK || strings.Join(rkeys, ",") != tc.want || cursor != tc.cursor {
			t.Errorf("listRecords%s: %d %v cursor %q, want %s cursor %q", tc.query, code, rkeys, cursor, tc.want, tc.cursor)
		}
	}
	for _, limit := range []string{"0", "101"} {
		if code, _, _ := list("&limit=" + limit); code != http.StatusBadRequest {
			t.Errorf("listRecords with limit %s: %d, want 400", limit, code)
		}
	}
}

// TestListRecordsUnknownRepo checks that a repo this PDS doesn't host, named
// by DID or by handle, is InvalidRequest (the reference's "Could not find
// repo"), not an empty page.
func TestListRecordsUnknownRepo(t *testing.T) {
	s, a := endpointTestServer(t)
	for _, repo := range []string{"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "nobody.pds.test"} {
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.listRecords?repo="+repo+"&collection=app.bsky.feed.post", "", nil)
		if w.Code != 400 || errorName(w) != "InvalidRequest" || !strings.Contains(w.Body.String(), "Could not find repo: "+repo) {
			t.Fatalf("repo=%s: %d %s", repo, w.Code, w.Body.String())
		}
	}
	// A hosted repo with nothing in the collection is still an empty page.
	w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.listRecords?repo="+a.Did+"&collection=app.bsky.feed.post", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"records":[]`) {
		t.Fatalf("hosted empty repo: %d %s", w.Code, w.Body.String())
	}
}
