package server

import (
	"bytes"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	atp "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/ipfs/go-cid"
	"github.com/ipld/go-car"
	"gorm.io/gorm"
)

func TestSyncGetRecordDuringWrite(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	const collection = "app.bsky.feed.post"
	mustApply(t, s, acct.Did,
		Op{Type: OpTypeCreate, Collection: collection, Rkey: strPtr("stable"), Record: rmPostRecord("unchanged")},
		Op{Type: OpTypeCreate, Collection: collection, Rkey: strPtr("two"), Record: rmPostRecord("original")},
	)
	want := walkMstLeaves(t, s, acct.Did)[collection+"/stable"]
	priv, err := atcrypto.ParsePrivateBytesK256(acct.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}

	pool, err := s.db.Client().DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	url := "/xrpc/com.atproto.sync.getRecord?did=" + acct.Did + "&collection=" + collection + "&rkey="
	for i := range 16 {
		before := currentRoot(t, s, acct.Did)
		done := make(chan struct{})
		var proofs [][]byte
		var readErr error
		go func() {
			defer close(done)
			for range 8 {
				e, rec := newRequestContext(http.MethodGet, url+"stable", "", nil)
				if readErr = s.handleSyncGetRecord(e); readErr != nil {
					return
				}
				if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/vnd.ipld.car" {
					readErr = fmt.Errorf("unexpected proof response: %d %s", rec.Code, rec.Header().Get("Content-Type"))
					return
				}
				proofs = append(proofs, rec.Body.Bytes())
			}
		}()
		mustApply(t, s, acct.Did, Op{Type: OpTypeUpdate, Collection: collection, Rkey: strPtr("two"), Record: rmPostRecord(fmt.Sprint(i))})
		<-done
		if readErr != nil {
			t.Fatalf("reading unchanged record: %v", readErr)
		}
		after := currentRoot(t, s, acct.Did)
		for _, proof := range proofs {
			checkProof(t, acct, pub, proof, before, after, want)
		}
	}
}

func TestSyncGetRecordUnknownRepo(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	const did = "did:web:unknown.test"
	e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.sync.getRecord?did="+did+"&collection=app.bsky.feed.post&rkey=one", "", nil)
	if err := s.handleSyncGetRecord(e); err != nil || rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte("RepoNotFound")) {
		t.Fatalf("unknown repo: %v, %d %s", err, rec.Code, rec.Body.String())
	}
	if _, ok := s.repoWriteLocks.Load(did); ok {
		t.Fatal("retained a lock for an unknown repo")
	}
}

// An account deleted after the existence check, before the proof reads its
// head, is RepoNotFound rather than a server error.
func TestSyncGetRecordRepoDeletedMidRequest(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	const collection = "app.bsky.feed.post"
	mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: collection, Rkey: strPtr("stable"), Record: rmPostRecord("unchanged")})

	// Delete the repo just before the proof's head read, after the handler
	// has found the account.
	var armed atomic.Bool
	cb := func(db *gorm.DB) {
		if db.Statement.Table != "repos" || len(db.Statement.Selects) != 1 || db.Statement.Selects[0] != "root" || !armed.CompareAndSwap(true, false) {
			return
		}
		if err := db.Session(&gorm.Session{NewDB: true}).Exec("DELETE FROM repos WHERE did = ?", acct.Did).Error; err != nil {
			t.Error(err)
		}
	}
	if err := s.db.Client().Callback().Query().Before("gorm:query").Register("test:delete_repo_before_head_read", cb); err != nil {
		t.Fatal(err)
	}
	armed.Store(true)
	e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.sync.getRecord?did="+acct.Did+"&collection="+collection+"&rkey=stable", "", nil)
	err := s.handleSyncGetRecord(e)
	if armed.Load() {
		t.Fatal("hook never fired")
	}
	if err != nil || rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte("RepoNotFound")) {
		t.Fatalf("deleted mid-request: %v, %d %s", err, rec.Code, rec.Body.String())
	}
}

func checkProof(t *testing.T, acct *testAccount, pub atcrypto.PublicKey, proof []byte, before, after, want cid.Cid) {
	t.Helper()
	// Either head is valid. Verify the path using only the response, even
	// when the write has already removed the older blocks from storage.
	cr, err := car.NewCarReader(bytes.NewReader(proof))
	if err != nil {
		t.Fatal(err)
	}
	if roots := cr.Header.Roots; len(roots) != 1 || (roots[0] != before && roots[0] != after) {
		t.Fatalf("proof roots %v, want %s or %s", roots, before, after)
	}
	commit, repo, err := atp.LoadRepoFromCAR(t.Context(), bytes.NewReader(proof))
	if err != nil {
		t.Fatal(err)
	}
	if err := commit.VerifySignature(pub); err != nil {
		t.Fatal(err)
	}
	_, got, err := repo.GetRecordBytes(t.Context(), "app.bsky.feed.post", "stable")
	if err != nil || got == nil || *got != want || commit.DID != acct.Did {
		t.Fatalf("proof for %s: record %v, want %s: %v", commit.DID, got, want, err)
	}
}
