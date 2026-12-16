package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

func insertTestRecord(t *testing.T, s *Server, did, nsid, rkey string, value map[string]any) string {
	t.Helper()
	cbor, err := lexdata.EncodeCBOR(value)
	if err != nil {
		t.Fatalf("marshal cbor: %v", err)
	}
	c, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(cbor)
	if err != nil {
		t.Fatalf("build cid: %v", err)
	}
	rec := models.Record{
		Did:       did,
		CreatedAt: "2024-01-01T00:00:00Z",
		Nsid:      nsid,
		Rkey:      rkey,
		Cid:       c.String(),
		Value:     cbor,
	}
	if err := s.db.Create(context.Background(), &rec, nil).Error; err != nil {
		t.Fatalf("insert record: %v", err)
	}
	return c.String()
}

// TestHandleRepoGetRecordFound returns the locally stored record.
func TestHandleRepoGetRecordFound(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")

	const nsid = "app.bsky.feed.post"
	const rkey = "3laaaaaaaaa2x"
	cidStr := insertTestRecord(t, s, acct.Did, nsid, rkey, map[string]any{
		"$type": nsid,
		"text":  "hello world",
	})

	e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.repo.getRecord?repo="+acct.Did+"&collection="+nsid+"&rkey="+rkey, "", nil)
	if err := s.handleRepoGetRecord(e); err != nil {
		t.Fatalf("handleRepoGetRecord: %v", err)
	}
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v; raw=%s", err, rec.Body.String())
	}
	if got, want := body["uri"], "at://"+acct.Did+"/"+nsid+"/"+rkey; got != want {
		t.Fatalf("uri = %v, want %s", got, want)
	}
	if got := body["cid"]; got != cidStr {
		t.Fatalf("cid = %v, want %s", got, cidStr)
	}
}

// TestHandleRepoGetRecordNotFound returns 400 RecordNotFound for a missing
// record instead of proxying upstream (which would return another record).
func TestHandleRepoGetRecordNotFound(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")

	const nsid = "app.bsky.feed.post"
	insertTestRecord(t, s, acct.Did, nsid, "3laaaaaaaaa2x", map[string]any{
		"$type": nsid,
		"text":  "hello world",
	})

	// s.passport / proxy collaborators are nil; if the handler fell through to
	// handleProxy it would not return a clean 400 RecordNotFound.
	e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.repo.getRecord?repo="+acct.Did+"&collection="+nsid+"&rkey=doesnotexist", "", nil)
	if err := s.handleRepoGetRecord(e); err != nil {
		t.Fatalf("handleRepoGetRecord: %v", err)
	}
	if rec.Code != 400 {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}

	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v; raw=%s", err, rec.Body.String())
	}
	if body["error"] != "RecordNotFound" {
		t.Fatalf("error = %q, want RecordNotFound; body=%s", body["error"], rec.Body.String())
	}
	// Bluesky's social-app substring-matches this phrase to detect a missing
	// (e.g. detached-quote) record, so the message must carry the at-uri.
	wantURI := "at://" + acct.Did + "/" + nsid + "/doesnotexist"
	if msg := body["message"]; !strings.Contains(msg, "Could not locate record: "+wantURI) {
		t.Fatalf("message = %q, want it to contain %q; body=%s", msg, "Could not locate record: "+wantURI, rec.Body.String())
	}
}

// TestRepoReadsResolveHandles checks that getRecord and describeRepo take a
// handle in repo, as the lexicon's at-identifier allows and the reference's
// getDidForActor and assertRepoAvailability resolve, and that a handle no
// account holds (or no repo at all) names nobody.
func TestRepoReadsResolveHandles(t *testing.T) {
	s, acct := endpointTestServer(t)
	other := s.createTestAccount(t, "other.pds.test")
	const nsid = "app.bsky.feed.post"
	insertTestRecord(t, s, other.Did, nsid, "one", map[string]any{"$type": nsid, "text": "other's"})
	cidStr := insertTestRecord(t, s, acct.Did, nsid, "one", map[string]any{"$type": nsid, "text": "hello"})

	for _, repo := range []string{acct.Did, acct.Handle, strings.ToUpper(acct.Handle)} {
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.getRecord?repo="+repo+"&collection="+nsid+"&rkey=one", "", nil)
		var got ComAtprotoRepoGetRecordResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Uri != "at://"+acct.Did+"/"+nsid+"/one" || got.Cid != cidStr {
			t.Fatalf("getRecord repo=%s: %d %s", repo, w.Code, w.Body.String())
		}
	}
	for _, repo := range []string{"nobody.pds.test", ""} {
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.getRecord?repo="+repo+"&collection="+nsid+"&rkey=one", "", nil)
		if w.Code != 400 || errorName(w) != "RecordNotFound" {
			t.Fatalf("getRecord repo=%q: %d %s", repo, w.Code, w.Body.String())
		}
	}

	for _, repo := range []string{"nobody.pds.test", ""} {
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.describeRepo?repo="+repo, "", nil)
		if w.Code != 400 || errorName(w) != "RepoNotFound" {
			t.Fatalf("describeRepo repo=%q: %d %s", repo, w.Code, w.Body.String())
		}
	}
}
