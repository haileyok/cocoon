package server

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/repocore"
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

	func() {
		defer func() {
			if p := recover(); p == nil {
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
