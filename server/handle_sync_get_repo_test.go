package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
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

// writeHook passes writes to w, and runs fn once, just before write number at.
type writeHook struct {
	w     io.Writer
	at    int
	calls int
	fn    func()
}

func (h *writeHook) Write(p []byte) (int, error) {
	h.calls++
	if h.calls == h.at {
		h.fn()
	}
	return h.w.Write(p)
}

// A write that commits while writeRepoCAR is part way through its rows
// changes none of the rest: they come from the snapshot its one statement
// started on, so the CAR is the whole repo at the old head. This guards
// against reading the blocks in pages; the head read racing the block read
// is covered by handle_sync_get_repo_race_test.go.
func TestWriteRepoCARWriteMidRead(t *testing.T) {
	s, acct, collection := getRepoRaceServer(t)
	before := toAtmos(t, currentRoot(t, s, acct.Did))
	n := countBlocks(t, s, acct.Did)
	buf := new(bytes.Buffer)
	// The header is one write and each block three: fire as the block after
	// the first half starts.
	h := &writeHook{w: buf, at: 1 + 3*int(n/2) + 1, fn: func() {
		mustApply(t, s, acct.Did, Op{Type: OpTypeUpdate, Collection: collection, Rkey: strPtr("two"), Record: rmPostRecord("edited")})
	}}
	ok, err := s.writeRepoCAR(t.Context(), h, acct.Did)
	if err != nil || !ok {
		t.Fatalf("writeRepoCAR: %v %v", ok, err)
	}
	if h.calls < h.at {
		t.Fatal("hook never fired")
	}
	if toAtmos(t, currentRoot(t, s, acct.Did)) == before {
		t.Fatal("write did not land")
	}
	if r := verifyRepoCAR(t, buf.Bytes(), acct.SigningKey); r != before {
		t.Fatalf("CAR root %s, want the head when the read began, %s", r, before)
	}
}

// writeRepoCAR reads blocks in index order rather than sorting them, also on
// a single-account PDS whose statistics say repos has one row (where a join
// from repos to blocks sorts).
func TestRepoCARQueryPlan(t *testing.T) {
	s, acct, _ := getRepoRaceServer(t)
	if err := s.db.Exec(t.Context(), "ANALYZE", nil).Error; err != nil {
		t.Fatal(err)
	}
	plan := sqliteQueryPlan(t, s, repoCARQuery, acct.Did, acct.Did)
	byRev := strings.Contains(plan, "SEARCH blocks USING INDEX idx_blocks_by_rev (did=?)") ||
		strings.Contains(plan, "SEARCH blocks USING COVERING INDEX idx_blocks_by_rev (did=?)")
	if strings.Contains(plan, "TEMP B-TREE") || !byRev {
		t.Fatalf("getRepo query plan:\n%s", plan)
	}
}
