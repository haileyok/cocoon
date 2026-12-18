package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos"
	"gorm.io/gorm"
)

// repoTables are the tables whose rows are a mix of two repos during an import.
var repoTables = []string{"records", "blocks", "public_blob_refs", "public_blob_indices"}

// readsMix are the functions that may use the rows of a repo during an import, and
// which of them.
var readsMix = map[string][]string{
	"(*Server).settleImport":          repoTables, // goes back
	"(*Server).storeImport":           repoTables, // a new import repairs the repo
	"(*Server).finishAccountDeletion": repoTables, // the account is gone
	// They go from the head by CIDs, and an import removes no block that the
	// head needs.
	"(*Server).handleSyncGetRecord": {"blocks"},
	"headStored":                    {"blocks"},
	"(*Server).setAccountStatus":    {"blocks"},
	// There is no row during an import, and without one it frees no blob.
	"(*spaceStore).gcBlobs": {"public_blob_indices"},
	// A start serves nobody yet. This notes the subject of a like in its own row, for
	// records of older versions,
	"migrateBacklinks": {"records"},
	// this can only make getRepo with since send more,
	"(*Server).migrateSinceFloor": {"repos", "blocks"},
	// and this leaves the blob index of such a repo to settleImport. It only fills in
	// the revs of references that an older version stored without.
	"(*Server).migratePublicBlobIndexes": {"public_blob_refs", "public_blob_indices", "repos", "blocks"},
}

// columnProbe is how gorm's migrator asks which columns a table has. It looks at none
// of the row's values.
var columnProbe = regexp.MustCompile("^SELECT \\* FROM `\\w+` LIMIT 1$")

// readsMixRightly tells whether s is by one of those.
func readsMixRightly(s recordedStmt) bool {
	if columnProbe.MatchString(s.Norm) {
		return true
	}
	for _, site := range s.stack {
		name, _, _ := strings.Cut(site, " ")
		if tables := readsMix[name]; tables != nil {
			return !slices.ContainsFunc(s.Tables, func(table string) bool {
				return slices.Contains(repoTables, table) && !slices.Contains(tables, table)
			})
		}
	}
	return false
}

// lateAppView is an AppView that hasn't followed the repos since they began, so
// answers get newer records merged in.
type lateAppView struct{ iv *inventory }

func (v lateAppView) RoundTrip(r *http.Request) (*http.Response, error) {
	profile := `{"did":"` + v.iv.alice.did + `","handle":"alice` + inventoryHandleDomain + `"}`
	body := "{}"
	switch r.URL.Path[strings.LastIndex(r.URL.Path, ".")+1:] {
	case "getRecord":
		return upstreamStub{}.RoundTrip(r)
	case "getProfile":
		body = profile
	case "getProfiles":
		body = `{"profiles":[` + profile + `]}`
	case "getTimeline", "getAuthorFeed", "getActorLikes":
		body = `{"feed":[]}`
	case "getPostThread":
		body = `{"thread":{"$type":"app.bsky.feed.defs#threadViewPost","post":{"uri":"at://` + v.iv.alice.did + `/app.bsky.feed.post/a"}}}`
	}
	return &http.Response{StatusCode: 200, Request: r, Body: io.NopCloser(strings.NewReader(body)),
		Header: http.Header{"Content-Type": {"application/json"}, "Atproto-Repo-Rev": {"2222222222222"}}}, nil
}

// moreRepoReaders are cases whose route has another one in inventoryCases that
// reads other tables.
func moreRepoReaders() []inventoryCase {
	postURI := func(iv *inventory) string {
		return "at://" + iv.alice.did + "/app.bsky.feed.post/" + iv.posts[3]
	}
	status := func(name string, subject func(iv *inventory) map[string]any) inventoryCase {
		return inventoryCase{"POST /xrpc/com.atproto.admin.updateSubjectStatus " + name, func(iv *inventory) inventoryCall {
			return inventoryCall{method: "POST", path: "/xrpc/com.atproto.admin.updateSubjectStatus", headers: map[string]string{"Authorization": adminAuth},
				body: map[string]any{"subject": subject(iv), "takedown": map[string]any{"applied": true}}}
		}}
	}
	subject := func(name string, kv func(iv *inventory) []string) inventoryCase {
		return inventoryCase{"GET /xrpc/com.atproto.admin.getSubjectStatus " + name, func(iv *inventory) inventoryCall {
			c := xrpcGet(nil, "com.atproto.admin.getSubjectStatus", kv(iv)...)
			c.headers = map[string]string{"Authorization": adminAuth}
			return c
		}}
	}
	return []inventoryCase{
		{"GET /xrpc/com.atproto.sync.getRepo (since)", func(iv *inventory) inventoryCall {
			return xrpcGet(nil, "com.atproto.sync.getRepo", "did", iv.alice.did, "since", "3222222222222")
		}},
		subject("(record)", func(iv *inventory) []string { return []string{"uri", postURI(iv)} }),
		subject("(blob)", func(iv *inventory) []string { return []string{"did", iv.alice.did, "blob", blobCID(iv.blobs[1])} }),
		status("(record)", func(iv *inventory) map[string]any {
			return map[string]any{"$type": "com.atproto.repo.strongRef", "uri": postURI(iv), "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"}
		}),
		status("(blob)", func(iv *inventory) map[string]any {
			return map[string]any{"$type": "com.atproto.admin.defs#repoBlobRef", "did": iv.alice.did, "cid": blobCID(iv.blobs[1])}
		}),
		{"a lexicon of an account here", func(iv *inventory) inventoryCall {
			return inventoryCall{want: 200, run: func() int {
				_, _, err := iv.s.readLocalLexicon(context.Background(), atmos.DID(iv.alice.did), "com.example.set")
				if errors.Is(err, errRepoUnsettled) {
					return 503
				} else if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
					iv.t.Error(err)
				}
				return 200
			}}
		}},
	}
}

// touchesRepo tells whether s goes to the rows of one of the repos, or may.
func touchesRepo(s recordedStmt, dids []string) bool {
	if !slices.ContainsFunc(s.Tables, func(table string) bool { return slices.Contains(repoTables, table) }) {
		return false
	}
	other := false
	for _, arg := range s.args {
		if did, ok := arg.Value.(string); ok && strings.HasPrefix(did, "did:") {
			if slices.Contains(dids, did) {
				return true
			}
			other = true
		}
	}
	return !other
}

// TestNobodyReadsHalfAnImport goes through all routes while every repo is in the
// middle of an import that can't be undone, and looks for statements that read
// or change those repos' rows. Whoever writes a new one reads through readRepo
// or takes the lock with lockRepo.
func TestNobodyReadsHalfAnImport(t *testing.T) {
	cases := slices.Concat(inventoryCases(), inventoryTimers(), moreRepoReaders())

	// Which of them go to those rows at all.
	start := func() *inventory {
		iv := newInventory(t, 1)
		iv.s.proxyHTTPClient = &http.Client{Transport: lateAppView{iv}}
		iv.s.config.FallbackProxy = inventoryAppView
		return iv
	}
	iv := start()
	uses := map[string]bool{}
	allDids := func(iv *inventory) (dids []string) {
		iv.scan(&dids, "SELECT did FROM repos")
		return dids
	}
	for _, c := range cases {
		r := iv.measure(c)
		dids := allDids(iv)
		uses[c.name] = slices.ContainsFunc(r.Stmts, func(s recordedStmt) bool { return touchesRepo(s, dids) })
	}
	for _, name := range []string{
		"GET /xrpc/com.atproto.repo.getRecord", "GET /xrpc/com.atproto.sync.getRepo", "GET /xrpc/com.atproto.sync.getBlob",
		"GET /xrpc/app.bsky.actor.getProfile", "GET /xrpc/app.bsky.feed.getPostThread", "GET /xrpc/app.bsky.feed.getTimeline",
		"POST /xrpc/com.atproto.repo.createRecord", "POST /xrpc/com.atproto.repo.uploadBlob", "a lexicon of an account here",
		"POST /xrpc/com.atproto.admin.updateSubjectStatus (record)", "GET /xrpc/com.atproto.admin.getSubjectStatus (record)",
		"timer: unchecked repos, once",
	} {
		if !uses[name] {
			t.Errorf("%s doesn't read the repo, so this test can't tell anything about it", name)
		}
	}

	iv = start()
	refused := 0
	for _, c := range cases {
		call := c.setup(iv)
		iv.settle()
		dids := allDids(iv)
		for _, did := range dids {
			if err := iv.s.db.Client().Save(&models.UnfinishedImport{Did: did, CreatedAt: time.Now()}).Error; err != nil {
				t.Fatal(err)
			}
			iv.s.repoGates.settle(did, errRepoUnsettled)
		}
		iv.exec("DELETE FROM public_blob_indices")
		// Going back removes all references first.
		iv.exec("INSERT OR IGNORE INTO public_blob_refs (did, nsid, rkey, blob_cid, rev) SELECT did, 'a.b.c', 'left', 'left', '' FROM repos")
		if c.name != "POST /xrpc/com.atproto.repo.importRepo" {
			iv.exec("CREATE TRIGGER no_way_back BEFORE DELETE ON public_blob_refs WHEN old.rkey = 'left' AND EXISTS (SELECT 1 FROM repos WHERE did = old.did) BEGIN SELECT RAISE(ABORT, 'test failure'); END")
		}

		iv.rec.take()
		var status int
		if call.run != nil {
			status = call.run()
		} else {
			status = iv.send(call).Code
		}
		iv.settle()
		for _, s := range iv.rec.take() {
			if touchesRepo(s, dids) && !readsMixRightly(s) {
				t.Errorf("%s uses rows of a repo that is being imported:\n  %.200s\n  %s", c.name, s.Norm, strings.Join(s.stack, "\n  "))
				break
			}
		}

		iv.exec("DROP TRIGGER IF EXISTS no_way_back")
		if err := iv.s.settleImports(t.Context()); err != nil {
			t.Fatal(err)
		}
		if broken := iv.s.repoGates.allBroken(); len(broken) != 0 {
			t.Fatalf("%s: %d repos are still closed", c.name, len(broken))
		}
		want := call.want
		if want == 0 {
			want = 200
		}
		if status != want {
			// Later cases may need what it does.
			if status != 503 || !uses[c.name] {
				t.Errorf("%s: status %d", c.name, status)
			}
			refused++
			t.Logf("refused: %s", c.name)
			iv.measure(c)
		}
	}
	if refused < 20 {
		t.Errorf("only %d requests were refused", refused)
	}
	t.Logf("%d of %d cases were refused", refused, len(cases))
}
