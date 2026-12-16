package server

import (
	"bytes"
	"context"
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// TestGetRepoMatchesStructScan checks that getRepo returns byte for byte the
// CAR the previous implementation built: the header, then every stored block
// of the repo, read as models.Block rows in rev order. The repo has creates,
// updates and deletes across many commits, and a second account's blocks
// must not leak in.
func TestGetRepoMatchesStructScan(t *testing.T) {
	s := newSubscribeTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	other := s.createTestAccount(t, "bob.pds.test")
	s.seedGenesisRepo(t, other.Did, other.SigningKey)
	for _, did := range []string{acct.Did, other.Did} {
		firehoseWrites(t, s, did)
		for i := range 40 {
			rk := fmt.Sprintf("3l3qo2vutsx%02d", i)
			mustApply(t, s, did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.like", Rkey: &rk, Record: typedRecord("app.bsky.feed.like", fmt.Sprint(i))})
		}
	}

	urepo, err := s.getRepoActorByDid(context.Background(), acct.Did)
	if err != nil {
		t.Fatal(err)
	}
	root, err := repoRootCID(urepo.Root)
	if err != nil {
		t.Fatal(err)
	}
	want := new(bytes.Buffer)
	hb, err := carutil.Header(root)
	if err != nil {
		t.Fatal(err)
	}
	want.Write(hb)
	var blocks []models.Block
	if err := s.db.Client().Raw("SELECT * FROM blocks WHERE did = ? ORDER BY rev ASC", acct.Did).Scan(&blocks).Error; err != nil {
		t.Fatal(err)
	}
	if len(blocks) < 50 {
		t.Fatalf("only %d blocks; the repo is too small to test", len(blocks))
	}
	for _, b := range blocks {
		if err := carutil.WriteBlock(want, b.Cid, b.Value); err != nil {
			t.Fatal(err)
		}
	}

	w := httptest.NewRecorder()
	c := echo.New().NewContext(httptest.NewRequest("GET", "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, nil), w)
	if err := s.handleSyncGetRepo(c); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 {
		t.Fatalf("getRepo: %d %s", w.Code, w.Body.String())
	}
	if !bytes.Equal(w.Body.Bytes(), want.Bytes()) {
		t.Fatalf("getRepo body differs from the struct-scan CAR (%d vs %d bytes)", w.Body.Len(), want.Len())
	}
}
