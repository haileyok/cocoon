package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"github.com/labstack/echo/v4"
)

// callHandler runs h, turning a panic into a test failure so the other
// subtests (and the follow-up write) still run.
func callHandler(t *testing.T, h echo.HandlerFunc, c echo.Context) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("handler panicked: %v", p)
		}
	}()
	if err := h(c); err != nil {
		t.Fatalf("handler returned err: %v", err)
	}
}

// repoHasPath opens the repo at its current head and reports whether path is
// in the MST.
func repoHasPath(t *testing.T, s *Server, did, path string) bool {
	t.Helper()
	ctx := context.Background()
	ra := mustRepoActor(t, s, did)
	root, err := cbor.ParseCIDBytes(ra.Repo.Root)
	if err != nil {
		t.Fatal(err)
	}
	r, err := openRepo(s.getBlockstore(ctx, did), root, did)
	if err != nil {
		t.Fatal(err)
	}
	got, err := treeGet(r.tree, path)
	if err != nil {
		t.Fatal(err)
	}
	return got != nil
}

func createRealPost(t *testing.T, s *Server, did, rkey string) {
	t.Helper()
	urepo := mustRepoActor(t, s, did)
	rec := postRecord("real")
	if _, err := s.repoman.applyWrites(context.Background(), urepo.Repo, []Op{
		{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &rkey, Record: &rec},
	}, nil, nil); err != nil {
		t.Fatalf("follow-up create: %v", err)
	}
}

// TestWritesRejectMissingValue: a create or update without a value is a 400
// InvalidRequest (the lexicon requires it) and leaves the repo untouched,
// including the cached tree a later write commits from.
func TestWritesRejectMissingValue(t *testing.T) {
	s, did := newApplyWritesServer(t)
	const ghost = "app.bsky.feed.post/3lghostghos2x"

	cases := []struct {
		name string
		path string
		h    echo.HandlerFunc
		body string
	}{
		{"applyWrites_create_after_valid_create", "/xrpc/com.atproto.repo.applyWrites", s.handleApplyWrites,
			`{"repo":%q,"writes":[` +
				`{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","rkey":"3lghostghos2x","value":{"$type":"app.bsky.feed.post","text":"ghost","createdAt":"2024-01-01T00:00:00Z"}},` +
				`{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","rkey":"3lnovaluenv2x"}]}`},
		{"applyWrites_create_null", "/xrpc/com.atproto.repo.applyWrites", s.handleApplyWrites,
			`{"repo":%q,"writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","rkey":"3lnovaluenv2x","value":null}]}`},
		{"applyWrites_update", "/xrpc/com.atproto.repo.applyWrites", s.handleApplyWrites,
			`{"repo":%q,"writes":[{"$type":"com.atproto.repo.applyWrites#update","collection":"app.bsky.feed.post","rkey":"3lnovaluenv2x"}]}`},
		{"createRecord", "/xrpc/com.atproto.repo.createRecord", s.handleCreateRecord,
			`{"repo":%q,"collection":"app.bsky.feed.post"}`},
		{"createRecord_null", "/xrpc/com.atproto.repo.createRecord", s.handleCreateRecord,
			`{"repo":%q,"collection":"app.bsky.feed.post","record":null}`},
		{"putRecord", "/xrpc/com.atproto.repo.putRecord", s.handlePutRecord,
			`{"repo":%q,"collection":"app.bsky.feed.post","rkey":"3lnovaluenv2x"}`},
		{"putRecord_null", "/xrpc/com.atproto.repo.putRecord", s.handlePutRecord,
			`{"repo":%q,"collection":"app.bsky.feed.post","rkey":"3lnovaluenv2x","record":null}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := importState(t, s, did)
			c, rec := newRequestContext(http.MethodPost, tc.path, fmt.Sprintf(tc.body, did), nil)
			c.Set("repo", mustRepoActor(t, s, did))
			c.Set("credentialKind", credentialLegacyAccess)
			callHandler(t, tc.h, c)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "InvalidRequest") {
				t.Fatalf("got %d %s, want 400 InvalidRequest", rec.Code, rec.Body.String())
			}
			if after := importState(t, s, did); !reflect.DeepEqual(after, before) {
				t.Fatal("rejected write changed the stored repo")
			}
		})
	}

	// The next write commits from the cached tree: it must not carry the
	// first batch's create along.
	createRealPost(t, s, did, "3lrealrealre2x")
	if !repoHasPath(t, s, did, "app.bsky.feed.post/3lrealrealre2x") {
		t.Fatal("follow-up record missing from the commit")
	}
	if repoHasPath(t, s, did, ghost) {
		t.Fatal("commit contains a record from a rejected batch")
	}
}

// TestWithRepoPanicDropsCachedTree: a callback that panics after changing the
// tree must not leave that change cached for the next write to commit.
func TestWithRepoPanicDropsCachedTree(t *testing.T) {
	ctx := context.Background()
	s, did := newApplyWritesServer(t)
	createRealPost(t, s, did, "3lseedseedse2x")

	ra := mustRepoActor(t, s, did)
	root, err := cbor.ParseCIDBytes(ra.Repo.Root)
	if err != nil {
		t.Fatal(err)
	}
	const ghost = "app.bsky.feed.post/3lghostghos2x"

	panicked := false
	func() {
		defer func() {
			// t.Fatal in the callback unwinds by Goexit, which recover
			// does not see: only report a lost panic if one was raised.
			if p := recover(); panicked && p == nil {
				t.Fatal("callback panic was swallowed")
			}
		}()
		_ = s.repoman.withRepo(ctx, did, root, func(r *openedRepo) (cbor.CID, error) {
			seed, err := treeGet(r.tree, "app.bsky.feed.post/3lseedseedse2x")
			if err != nil || seed == nil {
				t.Fatalf("seed record: %v", err)
			}
			if _, err := repocore.ApplyOp(r.tree, ghost, seed); err != nil {
				t.Fatal(err)
			}
			panicked = true
			panic("boom")
		})
	}()

	// The repo lock must have been released, or this deadlocks.
	createRealPost(t, s, did, "3lrealrealre2x")
	if !repoHasPath(t, s, did, "app.bsky.feed.post/3lrealrealre2x") {
		t.Fatal("follow-up record missing from the commit")
	}
	if repoHasPath(t, s, did, ghost) {
		t.Fatal("commit contains an op from a callback that panicked")
	}
}

// applyWritesReq posts body to handleApplyWrites as an OAuth client holding
// scopes, failing the test on a panic.
func applyWritesReq(t *testing.T, s *Server, did, body string, scopes ...string) *httptest.ResponseRecorder {
	t.Helper()
	c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.applyWrites", body, nil)
	c.Set("repo", mustRepoActor(t, s, did))
	if len(scopes) == 0 {
		c.Set("credentialKind", credentialLegacyAccess)
	} else {
		c.Set("credentialKind", credentialOAuth)
		c.Set("scopes", scopes)
	}
	callHandler(t, s.handleApplyWrites, c)
	return rec
}

func createOps(n int, mutate func(i int, w map[string]any)) []map[string]any {
	ws := make([]map[string]any, n)
	for i := range ws {
		ws[i] = map[string]any{
			"$type":      "com.atproto.repo.applyWrites#create",
			"collection": "app.bsky.feed.post",
			"rkey":       fmt.Sprintf("3lbulkbulk%03d", i),
			"value":      map[string]any(postRecord("bulk")),
		}
		if mutate != nil {
			mutate(i, ws[i])
		}
	}
	return ws
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// expectRejected asserts a 400 InvalidRequest (with message, when given) and
// an unchanged stored repo.
func expectRejected(t *testing.T, s *Server, did string, wantMsg string, do func() *httptest.ResponseRecorder) {
	t.Helper()
	before := importState(t, s, did)
	rec := do()
	var body struct{ Error, Message string }
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusBadRequest || body.Error != "InvalidRequest" {
		t.Fatalf("got %d %.200s, want 400 InvalidRequest", rec.Code, rec.Body.String())
	}
	if wantMsg != "" && body.Message != wantMsg {
		t.Fatalf("message %q, want %q", body.Message, wantMsg)
	}
	if after := importState(t, s, did); !reflect.DeepEqual(after, before) {
		t.Fatal("rejected write changed the stored repo")
	}
}

// TestApplyWritesTooManyWrites: the reference caps a batch at 200 writes,
// the most ops a relay accepts in one commit.
func TestApplyWritesTooManyWrites(t *testing.T) {
	s, did := newApplyWritesServer(t)
	expectRejected(t, s, did, "Too many writes. Max: 200", func() *httptest.ResponseRecorder {
		return applyWritesReq(t, s, did, mustJSON(t, map[string]any{"repo": did, "writes": createOps(201, nil)}))
	})
	rec := applyWritesReq(t, s, did, mustJSON(t, map[string]any{"repo": did, "validate": false, "writes": createOps(200, nil)}))
	if rec.Code != http.StatusOK {
		t.Fatalf("200 writes: got %d %s", rec.Code, rec.Body.String())
	}
}

// TestApplyWritesEmpty: an empty batch makes a commit that changes nothing,
// as it does on the reference PDS, but not for a client with no repo scope.
// The writes list itself is required.
func TestApplyWritesEmpty(t *testing.T) {
	s, did := newApplyWritesServer(t)
	empty := fmt.Sprintf(`{"repo":%q,"writes":[]}`, did)
	refuse := func(body string, code int, scopes ...string) {
		t.Helper()
		before := importState(t, s, did)
		if rec := applyWritesReq(t, s, did, body, scopes...); rec.Code != code {
			t.Errorf("%s with scopes %v: %d %s, want %d", body, scopes, rec.Code, rec.Body, code)
		}
		if !reflect.DeepEqual(importState(t, s, did), before) {
			t.Error("a refused batch changed the stored repo")
		}
	}
	refuse(fmt.Sprintf(`{"repo":%q}`, did), 400)
	refuse(fmt.Sprintf(`{"repo":%q,"writes":null}`, did), 400)
	refuse(empty, 403, "atproto")
	refuse(empty, 403, "atproto", "blob:*/*", "rpc:*?aud=did:web:x.test%23y")

	for _, scopes := range [][]string{nil, {"atproto", "transition:generic"}, {"atproto", "repo:com.example.foo?action=delete"}} {
		before := mustRepoActor(t, s, did).Repo
		rec := applyWritesReq(t, s, did, empty, scopes...)
		var out struct {
			Commit  RepoCommit
			Results *[]any
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("empty batch with scopes %v: %d %s", scopes, rec.Code, rec.Body)
		}
		after := mustRepoActor(t, s, did).Repo
		if out.Results == nil || len(*out.Results) != 0 || out.Commit.Rev != after.Rev || after.Rev <= before.Rev {
			t.Fatalf("empty batch: %s, rev %s to %s", rec.Body, before.Rev, after.Rev)
		}
	}
}

// TestApplyWritesUnknownType: the writes union is closed, so an unknown
// $type is refused rather than skipped.
func TestApplyWritesUnknownType(t *testing.T) {
	s, did := newApplyWritesServer(t)
	bogus := func(i int, w map[string]any) {
		if i == 1 {
			w["$type"] = "com.atproto.repo.applyWrites#upsert"
		}
	}
	expectRejected(t, s, did, `Expected one of "com.atproto.repo.applyWrites#create", "com.atproto.repo.applyWrites#update" or "com.atproto.repo.applyWrites#delete" (got "com.atproto.repo.applyWrites#upsert") at $.writes[1].$type`, func() *httptest.ResponseRecorder {
		return applyWritesReq(t, s, did, mustJSON(t, map[string]any{"repo": did, "writes": createOps(2, bogus)}))
	})
	t.Run("repoman", func(t *testing.T) {
		before := importState(t, s, did)
		rkey := "3lbogusbogu2x"
		rec := postRecord("bogus")
		if _, err := s.repoman.applyWrites(context.Background(), mustRepoActor(t, s, did).Repo, []Op{
			{Type: "com.atproto.repo.applyWrites#upsert", Collection: "app.bsky.feed.post", Rkey: &rkey, Record: &rec},
		}, nil, nil); err == nil {
			t.Fatal("applyWrites with an unknown op type succeeded")
		}
		if after := importState(t, s, did); !reflect.DeepEqual(after, before) {
			t.Fatal("unknown op type changed the stored repo")
		}
	})
}

func storedRecordType(t *testing.T, s *Server, did, collection, rkey string) any {
	t.Helper()
	var r models.Record
	if err := s.db.Client().Where("did = ? AND nsid = ? AND rkey = ?", did, collection, rkey).First(&r).Error; err != nil {
		t.Fatal(err)
	}
	m, err := lexdata.DecodeStoredRecord(r.Value)
	if err != nil {
		t.Fatal(err)
	}
	return m["$type"]
}

// TestWritesRecordType: as in the reference's prepareWrite, a record with
// no $type gets the collection, and one naming another collection is
// refused, on every write path.
func TestWritesRecordType(t *testing.T) {
	s, did := newApplyWritesServer(t)
	const coll = "app.bsky.feed.post"
	untyped := `{"text":"x","createdAt":"2024-01-01T00:00:00Z"}`
	wrong := `{"$type":"app.bsky.feed.like","text":"x","createdAt":"2024-01-01T00:00:00Z"}`
	const wrongMsg = "Invalid $type: expected app.bsky.feed.post, got app.bsky.feed.like"

	handlerReq := func(path string, h echo.HandlerFunc, body string) func() *httptest.ResponseRecorder {
		return func() *httptest.ResponseRecorder {
			c, rec := newRequestContext(http.MethodPost, path, body, nil)
			c.Set("repo", mustRepoActor(t, s, did))
			c.Set("credentialKind", credentialLegacyAccess)
			callHandler(t, h, c)
			return rec
		}
	}
	write := func(typ, rkey, value string) string {
		return fmt.Sprintf(`{"repo":%q,"writes":[{"$type":"com.atproto.repo.applyWrites#%s","collection":%q,"rkey":%q,"value":%s}]}`, did, typ, coll, rkey, value)
	}

	t.Run("fills_missing", func(t *testing.T) {
		if rec := applyWritesReq(t, s, did, write("create", "3ltypetypet2x", untyped)); rec.Code != http.StatusOK {
			t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
		}
		if got := storedRecordType(t, s, did, coll, "3ltypetypet2x"); got != coll {
			t.Fatalf("create stored $type %v", got)
		}
		if rec := applyWritesReq(t, s, did, write("update", "3ltypetypet2x", untyped)); rec.Code != http.StatusOK {
			t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
		}
		if got := storedRecordType(t, s, did, coll, "3ltypetypet2x"); got != coll {
			t.Fatalf("update stored $type %v", got)
		}
	})
	for _, tc := range []struct {
		name string
		do   func() *httptest.ResponseRecorder
	}{
		{"applyWrites_create", func() *httptest.ResponseRecorder {
			return applyWritesReq(t, s, did, write("create", "3lwrongwron2x", wrong))
		}},
		{"applyWrites_update", func() *httptest.ResponseRecorder {
			return applyWritesReq(t, s, did, write("update", "3ltypetypet2x", wrong))
		}},
		{"applyWrites_null_type", func() *httptest.ResponseRecorder {
			return applyWritesReq(t, s, did, write("create", "3lwrongwron2x", `{"$type":null}`))
		}},
		{"createRecord", handlerReq("/xrpc/com.atproto.repo.createRecord", s.handleCreateRecord,
			fmt.Sprintf(`{"repo":%q,"collection":%q,"record":%s}`, did, coll, wrong))},
		{"putRecord", handlerReq("/xrpc/com.atproto.repo.putRecord", s.handlePutRecord,
			fmt.Sprintf(`{"repo":%q,"collection":%q,"rkey":"3ltypetypet2x","record":%s}`, did, coll, wrong))},
	} {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			msg := wrongMsg
			if tc.name == "applyWrites_null_type" {
				msg = ""
			}
			expectRejected(t, s, did, msg, tc.do)
		})
	}
}

// typedRecord is rmPostRecord with its $type set to collection, which
// applyWrites requires.
func typedRecord(collection, text string) *MarshalableMap {
	mm := rmPostRecord(text)
	(*mm)["$type"] = collection
	return mm
}
