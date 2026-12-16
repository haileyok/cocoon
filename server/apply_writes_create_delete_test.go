package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos"
)

func newApplyWritesServer(t *testing.T) (*Server, string) {
	t.Helper()
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	return s, acct.Did
}

func postRecord(text string) MarshalableMap {
	return MarshalableMap{
		"$type":     "app.bsky.feed.post",
		"text":      text,
		"createdAt": "2024-01-01T00:00:00Z",
	}
}

// TestApplyWritesCreateThenDeleteSameRkey reproduces the atomic create+delete
// applyWrites path (create rkey A and delete rkey A in one batch).
func TestApplyWritesCreateThenDeleteSameRkey(t *testing.T) {
	ctx := context.Background()
	s, did := newApplyWritesServer(t)
	urepo, err := s.getRepoActorByDid(ctx, did)
	if err != nil {
		t.Fatalf("getRepoActorByDid: %v", err)
	}

	rkey := "3laaaaaaaaa2x"
	rec := postRecord("hello")
	ops := []Op{
		{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &rkey, Record: &rec},
		{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: &rkey},
	}
	if _, err := s.repoman.applyWrites(ctx, urepo.Repo, ops, nil, nil); err != nil {
		t.Fatalf("applyWrites create+delete (same rkey): %v", err)
	}
}

// TestApplyWritesCreateAndDeleteOther creates a new record and deletes a
// pre-existing record in one atomic batch.
func TestApplyWritesCreateAndDeleteOther(t *testing.T) {
	ctx := context.Background()
	s, did := newApplyWritesServer(t)
	urepo, err := s.getRepoActorByDid(ctx, did)
	if err != nil {
		t.Fatalf("getRepoActorByDid: %v", err)
	}

	// Seed an existing record B.
	rkeyB := "3lbbbbbbbbb2x"
	recB := postRecord("first")
	if _, err := s.repoman.applyWrites(ctx, urepo.Repo, []Op{
		{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &rkeyB, Record: &recB},
	}, nil, nil); err != nil {
		t.Fatalf("seed record B: %v", err)
	}

	// Reload repo head/rev.
	urepo, err = s.getRepoActorByDid(ctx, did)
	if err != nil {
		t.Fatalf("reload repo: %v", err)
	}

	// Atomic: create A, delete B.
	rkeyA := "3laaaaaaaaa2x"
	recA := postRecord("second")
	if _, err := s.repoman.applyWrites(ctx, urepo.Repo, []Op{
		{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &rkeyA, Record: &recA},
		{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: &rkeyB},
	}, nil, nil); err != nil {
		t.Fatalf("applyWrites create A + delete B: %v", err)
	}
}

// applyWritesHTTP runs com.atproto.repo.applyWrites through its handler.
func applyWritesHTTP(t *testing.T, s *Server, did string, writes []map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{"repo": did, "writes": writes})
	if err != nil {
		t.Fatal(err)
	}
	e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.applyWrites", string(body), nil)
	e.Set("repo", mustRepoActor(t, s, did))
	e.Set("credentialKind", credentialLegacyAccess)
	if err := s.handleApplyWrites(e); err != nil {
		t.Fatalf("handleApplyWrites: %v", err)
	}
	return rec
}

// TestApplyWritesCreateWithoutRkey checks that a #create with no rkey gets a
// generated TID, as the lexicon makes rkey optional for creates and the
// reference PDS (and createRecord) mint one.
func TestApplyWritesCreateWithoutRkey(t *testing.T) {
	ctx := context.Background()
	s, did := newApplyWritesServer(t)
	const coll = "app.bsky.feed.post"

	evts, cancel, err := s.evtman.Subscribe(ctx, "test", func(*firehose.Event) bool { return true }, nil)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer cancel()

	rec := applyWritesHTTP(t, s, did, []map[string]any{{
		"$type":      OpTypeCreate.String(),
		"collection": coll,
		"value":      postRecord("no rkey"),
	}})
	if rec.Code != http.StatusOK {
		t.Fatalf("create without rkey: status %d, body %s", rec.Code, rec.Body.String())
	}
	var out ComAtprotoRepoApplyWritesOutput
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 1 || out.Results[0].Uri == nil || out.Results[0].Cid == nil {
		t.Fatalf("results = %s", rec.Body.String())
	}
	prefix := "at://" + did + "/" + coll + "/"
	uri := *out.Results[0].Uri
	if !strings.HasPrefix(uri, prefix) {
		t.Fatalf("uri %q lacks prefix %q", uri, prefix)
	}
	rkey := strings.TrimPrefix(uri, prefix)
	if _, err := atmos.ParseTID(rkey); err != nil {
		t.Fatalf("generated rkey %q is not a TID: %v", rkey, err)
	}

	select {
	case evt := <-evts:
		c := evt.RepoCommit
		if c == nil || len(c.Ops) != 1 {
			t.Fatalf("want one-op commit event, got %+v", evt)
		}
		op := c.Ops[0]
		if op.Action != "create" || op.Path != coll+"/"+rkey || !op.CID.HasVal() || op.CID.Val().Link != *out.Results[0].Cid {
			t.Fatalf("firehose op = %+v, want create %s/%s %s", op, coll, rkey, *out.Results[0].Cid)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no commit event")
	}

	var stored []models.Record
	if err := s.db.Raw(ctx, "SELECT * FROM records WHERE did = ? AND nsid = ?", nil, did, coll).Scan(&stored).Error; err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].Rkey != rkey || stored[0].Cid != *out.Results[0].Cid {
		t.Fatalf("records = %+v, want one %s %s", stored, rkey, *out.Results[0].Cid)
	}
}

// TestApplyWritesMissingRkeyRejected checks that updates and deletes without
// an rkey, and a create with an empty one, stay 400 InvalidRequest (the
// reference PDS fails them in lexicon validation) and leave the repo alone.
func TestApplyWritesMissingRkeyRejected(t *testing.T) {
	s, did := newApplyWritesServer(t)
	for name, write := range map[string]map[string]any{
		"update":       {"$type": OpTypeUpdate.String(), "collection": "app.bsky.feed.post", "value": postRecord("x")},
		"delete":       {"$type": OpTypeDelete.String(), "collection": "app.bsky.feed.post"},
		"create empty": {"$type": OpTypeCreate.String(), "collection": "app.bsky.feed.post", "rkey": "", "value": postRecord("x")},
	} {
		t.Run(name, func(t *testing.T) {
			before := importState(t, s, did)
			rec := applyWritesHTTP(t, s, did, []map[string]any{write})
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"InvalidRequest"`) {
				t.Fatalf("status %d, body %s; want 400 InvalidRequest", rec.Code, rec.Body.String())
			}
			if after := importState(t, s, did); !reflect.DeepEqual(after, before) {
				t.Fatal("rejected write changed the repo")
			}
		})
	}
}
