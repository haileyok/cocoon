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
	for _, q := range []string{"?limit=0", "?limit=1001", "?limit=x", "?cursor=nope", "?cursor=123::",
		"?cursor=" + url.QueryEscape("x::did:plc:a"), "?cursor=" + url.QueryEscape("2025'--::did:plc:a"), "?cursor=" + url.QueryEscape("::did:plc:a")} {
		if code, _, body := listReposPage(t, s, q); code != 400 || !strings.Contains(body, "InvalidRequest") {
			t.Fatalf("%s: %d %s", q, code, body)
		}
	}
}

// TestListReposUsesIndex checks that SQLite plans the handler's own page
// query, first page and later pages, as an index scan rather than a full
// scan and sort of repos.
func TestListReposUsesIndex(t *testing.T) {
	s := newTestServer(t)
	for _, after := range []*listReposCursor{nil, {key: "2025-01-02 03:04:05+00:00", did: "did:plc:x"}} {
		query, params := s.listReposQuery(after, 10)
		var plan []struct{ Detail string }
		if err := s.db.Raw(t.Context(), "EXPLAIN QUERY PLAN "+query, nil, params...).Scan(&plan).Error; err != nil {
			t.Fatal(err)
		}
		var details []string
		for _, p := range plan {
			details = append(details, p.Detail)
		}
		joined := strings.Join(details, "; ")
		if !strings.Contains(joined, "idx_repos_created_at_did") || strings.Contains(joined, "TEMP B-TREE") {
			t.Fatalf("cursor %v: plan: %s", after, joined)
		}
	}
}

// TestListReposMixedCreatedAtFormats pages through a SQLite repos table whose
// created_at values were stored in different text formats over the years:
// gorm/mattn's own format in several zones, older ISO "T…Z" strings, and an
// integer. SQLite orders these as stored, so the cursor must carry the
// stored value; re-formatting it as a time made a "T…Z" row compare below
// its own cursor and come back forever. Every repo must be listed exactly
// once at every page size.
func TestListReposMixedCreatedAtFormats(t *testing.T) {
	s, _ := endpointTestServer(t)
	ctx := t.Context()
	if err := s.db.Exec(ctx, "DELETE FROM repos", nil).Error; err != nil {
		t.Fatal(err)
	}
	head := cbor.ComputeCID(cbor.CodecDagCBOR, []byte("head")).Bytes()
	stored := []any{
		"2025-01-02T03:04:05Z",
		"2025-01-02T03:04:05Z", // a tie, broken by did
		"2025-01-02T03:04:05.123Z",
		"2025-01-02 03:04:05+00:00",
		"2025-01-02 03:04:05.000000001+00:00",
		"2025-01-02 03:04:05.5-08:00",
		"2025-01-01 19:04:05-08:00",
		"2025-01-02 03:04:05+00:00",
		int64(1735787045),
	}
	want := map[string]bool{}
	for i, v := range stored {
		acct := s.createTestAccount(t, fmt.Sprintf("mixed%d.pds.test", i))
		if err := s.db.Exec(ctx, "UPDATE repos SET created_at = ?, root = ? WHERE did = ?", nil, v, head, acct.Did).Error; err != nil {
			t.Fatal(err)
		}
		want[acct.Did] = true
	}

	for _, limit := range []int{1, 2, 3} {
		t.Run(fmt.Sprint("limit=", limit), func(t *testing.T) {
			seen := map[string]int{}
			cursor := ""
			for pages := 0; ; pages++ {
				if pages > len(stored)+2 {
					t.Fatalf("pagination did not terminate; seen %v", seen)
				}
				q := fmt.Sprintf("?limit=%d", limit)
				if cursor != "" {
					q += "&cursor=" + url.QueryEscape(cursor)
				}
				code, resp, body := listReposPage(t, s, q)
				if code != 200 {
					t.Fatalf("page %d: %d %s", pages, code, body)
				}
				for _, r := range resp.Repos {
					seen[r.Did]++
				}
				if resp.Cursor == nil {
					break
				}
				cursor = *resp.Cursor
			}
			for did := range want {
				if seen[did] != 1 {
					t.Fatalf("%s listed %d times; seen %v", did, seen[did], seen)
				}
			}
			if len(seen) != len(want) {
				t.Fatalf("listed %d repos, want %d", len(seen), len(want))
			}
		})
	}
}

// TestListReposNumericCreatedAt walks repos whose created_at was stored as
// integers next to text timestamps. created_at has NUMERIC affinity, so
// SQLite compares a numeric-looking cursor key as a number (999 < 1000),
// not as bytes ("1000" < "999"); the walk must follow SQLite's order, and a
// numeric cursor a client makes up is an ordinary position, not an error.
func TestListReposNumericCreatedAt(t *testing.T) {
	s, _ := endpointTestServer(t)
	ctx := t.Context()
	if err := s.db.Exec(ctx, "DELETE FROM repos", nil).Error; err != nil {
		t.Fatal(err)
	}
	head := cbor.ComputeCID(cbor.CodecDagCBOR, []byte("head")).Bytes()
	want := map[string]bool{}
	for i, v := range []any{int64(999), int64(1000), int64(5), "2025-01-02 03:04:05+00:00", int64(1000)} {
		acct := s.createTestAccount(t, fmt.Sprintf("num%d.pds.test", i))
		if err := s.db.Exec(ctx, "UPDATE repos SET created_at = ?, root = ? WHERE did = ?", nil, v, head, acct.Did).Error; err != nil {
			t.Fatal(err)
		}
		want[acct.Did] = true
	}
	for _, limit := range []int{1, 2} {
		seen := map[string]int{}
		cursor := ""
		for pages := 0; ; pages++ {
			if pages > 10 {
				t.Fatalf("limit %d: pagination did not terminate; seen %v", limit, seen)
			}
			q := fmt.Sprintf("?limit=%d", limit)
			if cursor != "" {
				q += "&cursor=" + url.QueryEscape(cursor)
			}
			code, resp, body := listReposPage(t, s, q)
			if code != 200 {
				t.Fatalf("limit %d page %d: %d %s", limit, pages, code, body)
			}
			for _, r := range resp.Repos {
				seen[r.Did]++
			}
			if resp.Cursor == nil {
				break
			}
			cursor = *resp.Cursor
		}
		if len(seen) != len(want) {
			t.Fatalf("limit %d: listed %v, want %d repos", limit, seen, len(want))
		}
		for did, n := range seen {
			if n != 1 || !want[did] {
				t.Fatalf("limit %d: %s listed %d times", limit, did, n)
			}
		}
	}
	// A made-up numeric position is a valid cursor: the rows after it.
	for _, c := range []string{"5::did:x", "999::did:plc:zzzz"} {
		if code, _, body := listReposPage(t, s, "?cursor="+url.QueryEscape(c)); code != 200 {
			t.Fatalf("cursor %s: %d %s", c, code, body)
		}
	}
}

// TestListReposSkipsNullCreatedAt checks that a row without created_at
// neither stalls the walk (its empty key made a malformed cursor) nor hides
// the rows after it.
func TestListReposSkipsNullCreatedAt(t *testing.T) {
	s, _ := endpointTestServer(t)
	ctx := t.Context()
	if err := s.db.Exec(ctx, "DELETE FROM repos", nil).Error; err != nil {
		t.Fatal(err)
	}
	head := cbor.ComputeCID(cbor.CodecDagCBOR, []byte("head")).Bytes()
	var want []string
	for i := range 3 {
		acct := s.createTestAccount(t, fmt.Sprintf("null%d.pds.test", i))
		var created any = fmt.Sprintf("2025-01-0%d 00:00:00+00:00", i+1)
		if i == 0 {
			created = nil
		} else {
			want = append(want, acct.Did)
		}
		if err := s.db.Exec(ctx, "UPDATE repos SET created_at = ?, root = ? WHERE did = ?", nil, created, head, acct.Did).Error; err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	cursor := ""
	for pages := 0; ; pages++ {
		if pages > 5 {
			t.Fatal("pagination did not terminate")
		}
		q := "?limit=1"
		if cursor != "" {
			q += "&cursor=" + url.QueryEscape(cursor)
		}
		code, resp, body := listReposPage(t, s, q)
		if code != 200 {
			t.Fatalf("page %d: %d %s", pages, code, body)
		}
		for _, r := range resp.Repos {
			got = append(got, r.Did)
		}
		if resp.Cursor == nil {
			break
		}
		cursor = *resp.Cursor
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("listed %v, want %v", got, want)
	}
}

// TestListReposNextCursorRefusesNoProgress checks the loop guard: a next
// cursor identical to the incoming one is refused (the handler answers 400),
// and any other is handed out, whatever its byte order relative to the
// incoming one.
func TestListReposNextCursorRefusesNoProgress(t *testing.T) {
	s := newTestServer(t)
	row := listReposRow{CreatedKey: "1000", Did: "did:plc:b"}
	if _, ok := s.listReposNextCursor("1000::did:plc:b", row); ok {
		t.Fatal("identical cursor accepted")
	}
	for _, incoming := range []string{"", "999::did:plc:z", "1000::did:plc:a", "2025-01-01 00:00:00+00:00::did:plc:a"} {
		if next, ok := s.listReposNextCursor(incoming, row); !ok || next != "1000::did:plc:b" {
			t.Fatalf("incoming %q: next %q ok %v", incoming, next, ok)
		}
	}
}
