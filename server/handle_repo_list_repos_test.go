package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jcalabro/atmos/cbor"
)

func listReposPage(t *testing.T, s *Server, query string) (int, ComAtprotoSyncListReposResponse, string) {
	t.Helper()
	w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.listRepos"+query, "", nil)
	var resp ComAtprotoSyncListReposResponse
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v: %s", err, w.Body.String())
		}
	}
	return w.Code, resp, w.Body.String()
}

// TestListReposPaginates walks listRepos one small page at a time and checks
// that every account with a repo is listed exactly once, oldest first, that
// accounts sharing a created_at are split across pages correctly, and that
// an account without a usable root is skipped instead of failing the page.
func TestListReposPaginates(t *testing.T) {
	// SQLite compares created_at as text, offset included, so check a
	// server running outside UTC too.
	for _, loc := range []*time.Location{time.UTC, time.FixedZone("PST", -8*3600)} {
		t.Run(loc.String(), func(t *testing.T) { testListReposPaginates(t, loc) })
	}
}

func testListReposPaginates(t *testing.T, loc *time.Location) {
	s, _ := endpointTestServer(t)
	ctx := t.Context()
	if err := s.db.Exec(ctx, "DELETE FROM repos", nil).Error; err != nil {
		t.Fatal(err)
	}

	base := time.Date(2025, 1, 2, 3, 4, 5, 0, loc)
	head := cbor.ComputeCID(cbor.CodecDagCBOR, []byte("head"))
	var want []string
	for i := range 12 {
		acct := s.createTestAccount(t, fmt.Sprintf("u%d.pds.test", i))
		// Several accounts share a timestamp, and some differ by less than
		// a millisecond, so the cursor has to carry both halves exactly.
		created := base.Add(time.Duration(i/3) * 300 * time.Microsecond)
		root := head.Bytes()
		switch i {
		case 4:
			root = nil // no commit yet
		case 7:
			root = []byte{0x01, 0x02} // unreadable
		}
		if err := s.db.Exec(ctx, "UPDATE repos SET created_at = ?, root = ?, rev = ? WHERE did = ?", nil, created, root, "rev"+acct.Did, acct.Did).Error; err != nil {
			t.Fatal(err)
		}
		if root != nil && i != 7 {
			want = append(want, acct.Did)
		}
	}
	if err := s.db.Exec(ctx, "UPDATE repos SET deactivated = true WHERE did = ?", nil, want[2]).Error; err != nil {
		t.Fatal(err)
	}

	var got []string
	cursor := ""
	for pages := 0; ; pages++ {
		if pages > 20 {
			t.Fatal("pagination did not terminate")
		}
		q := "?limit=2"
		if cursor != "" {
			q += "&cursor=" + url.QueryEscape(cursor)
		}
		code, resp, body := listReposPage(t, s, q)
		if code != 200 {
			t.Fatalf("page %d: %d %s", pages, code, body)
		}
		for _, r := range resp.Repos {
			got = append(got, r.Did)
			if r.Head != head.String() || r.Rev != "rev"+r.Did {
				t.Fatalf("repo %s: head %q rev %q", r.Did, r.Head, r.Rev)
			}
			wantActive := r.Did != want[2]
			if r.Active != wantActive || (r.Status != nil) == wantActive {
				t.Fatalf("repo %s: active=%v status=%v", r.Did, r.Active, r.Status)
			}
		}
		if resp.Cursor == nil {
			if len(resp.Repos) != 0 {
				t.Fatalf("page %d: repos without cursor", pages)
			}
			break
		}
		cursor = *resp.Cursor
	}

	// The expected order is (created_at, did).
	var ordered []string
	if err := s.db.Raw(ctx, "SELECT did FROM repos WHERE length(root) > 2 ORDER BY created_at, did", nil).Scan(&ordered).Error; err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != strings.Join(ordered, ",") || len(got) != len(want) {
		t.Fatalf("listed\n%v\nwant\n%v", got, ordered)
	}

	// The default page holds everything here; a limit outside 1..1000 and a
	// malformed cursor are request errors.
	if code, resp, body := listReposPage(t, s, ""); code != 200 || len(resp.Repos) != len(want) {
		t.Fatalf("default page: %d %s", code, body)
	}
	for _, q := range []string{"?limit=0", "?limit=1001", "?limit=x", "?cursor=nope", "?cursor=123::", "?cursor=" + url.QueryEscape("x::did:plc:a")} {
		if code, _, body := listReposPage(t, s, q); code != 400 || !strings.Contains(body, "InvalidRequest") {
			t.Fatalf("%s: %d %s", q, code, body)
		}
	}
}

// TestListReposUsesIndex checks that SQLite plans the keyset page as an index
// scan rather than a full scan and sort of repos.
func TestListReposUsesIndex(t *testing.T) {
	s := newTestServer(t)
	var plan []struct{ Detail string }
	if err := s.db.Raw(t.Context(), "EXPLAIN QUERY PLAN SELECT did, created_at, rev, root, deactivated, takedown_ref FROM repos WHERE (created_at, did) > (?, ?) ORDER BY created_at ASC, did ASC LIMIT ?", nil, time.Now(), "did:plc:x", 10).Scan(&plan).Error; err != nil {
		t.Fatal(err)
	}
	var details []string
	for _, p := range plan {
		details = append(details, p.Detail)
	}
	joined := strings.Join(details, "; ")
	if !strings.Contains(joined, "idx_repos_created_at_did") || strings.Contains(joined, "TEMP B-TREE") {
		t.Fatalf("plan: %s", joined)
	}
}
