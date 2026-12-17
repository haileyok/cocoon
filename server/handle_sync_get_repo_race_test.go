package server

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	arepo "github.com/jcalabro/atmos/repo"
	"gorm.io/gorm"
)

// verifyRepoCAR checks a full sync.getRepo CAR the way a relay or a verifier
// does: every block hashes to its CID (the CAR reader checks), the header's
// root is a block in the CAR, that block is a commit signed by the account's
// key, and every MST node and record block reachable from the commit is in
// the CAR. It returns the root.
func verifyRepoCAR(t *testing.T, car []byte, signingKey []byte) cbor.CID {
	t.Helper()
	store, root, err := arepo.LoadBlocksFromCAR(bytes.NewReader(car))
	if err != nil {
		t.Fatalf("read CAR: %v", err)
	}
	data, err := store.GetBlock(root)
	if err != nil {
		t.Fatalf("CAR lacks its root commit %s: %v", root, err)
	}
	commit, err := arepo.DecodeCommitCBOR(data)
	if err != nil {
		t.Fatalf("decode commit: %v", err)
	}
	k, err := atcrypto.ParsePrivateK256(signingKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := commit.VerifySignature(k.PublicKey()); err != nil {
		t.Fatalf("commit signature: %v", err)
	}
	if _, _, err := arepo.LoadCompleteFromCAR(bytes.NewReader(car)); err != nil {
		t.Fatalf("CAR is not a complete repo: %v", err)
	}
	return root
}

// getRepoRaceServer is a repo with "two" (edited or deleted by the tests)
// and enough other records for a tree several nodes deep, so a write
// replaces interior nodes as well as the commit.
func getRepoRaceServer(t *testing.T) (*Server, *testAccount, string) {
	t.Helper()
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	const collection = "app.bsky.feed.post"
	ops := []Op{{Type: OpTypeCreate, Collection: collection, Rkey: strPtr("two"), Record: rmPostRecord("original")}}
	for i := range 60 {
		ops = append(ops, Op{Type: OpTypeCreate, Collection: collection, Rkey: strPtr(fmt.Sprintf("r%03d", i)), Record: rmPostRecord(fmt.Sprint(i))})
	}
	mustApply(t, s, acct.Did, ops...)
	return s, acct, collection
}

// onFirstBlockRead runs fn once, just before the first statement after arm
// that reads the blocks table. Statements that only touch repos and actors
// (the read middleware's and a handler's account lookup) pass it by.
func onFirstBlockRead(t *testing.T, s *Server, name string, fn func(db *gorm.DB)) (arm func(), fired func() bool) {
	t.Helper()
	var armed atomic.Bool
	cb := func(db *gorm.DB) {
		if !strings.Contains(db.Statement.SQL.String(), "blocks") || !armed.CompareAndSwap(true, false) {
			return
		}
		fn(db)
	}
	if err := s.db.Client().Callback().Row().Before("gorm:row").Register(name, cb); err != nil {
		t.Fatal(err)
	}
	return func() { armed.Store(true) }, func() bool { return !armed.Load() }
}

// A write that commits just before the handler reads the blocks, after a
// handler that reads the head on its own has done so, deletes the old commit
// and the nodes and records the write replaced. The CAR must still be one
// complete repo, at either head.
func TestSyncGetRepoWriteBeforeBlockRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   func(collection string) Op
	}{
		{"update", func(c string) Op {
			return Op{Type: OpTypeUpdate, Collection: c, Rkey: strPtr("two"), Record: rmPostRecord("edited")}
		}},
		{"delete", func(c string) Op { return Op{Type: OpTypeDelete, Collection: c, Rkey: strPtr("two")} }},
		{"create", func(c string) Op {
			return Op{Type: OpTypeCreate, Collection: c, Rkey: strPtr("new"), Record: rmPostRecord("new")}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, acct, collection := getRepoRaceServer(t)
			before := toAtmos(t, currentRoot(t, s, acct.Did))

			writeDone := make(chan struct{})
			arm, fired := onFirstBlockRead(t, s, "test:write_before_block_read", func(*gorm.DB) {
				go func() {
					defer close(writeDone)
					mustApply(t, s, acct.Did, tc.op(collection))
				}()
				// Let the write commit, unless something holds it back.
				select {
				case <-writeDone:
				case <-time.After(500 * time.Millisecond):
				}
			})
			arm()
			w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, "", nil)
			if !fired() {
				t.Fatal("hook never fired")
			}
			<-writeDone
			after := toAtmos(t, currentRoot(t, s, acct.Did))
			if after == before {
				t.Fatal("write did not land")
			}
			if w.Code != http.StatusOK {
				t.Fatalf("getRepo across a write: %d %s", w.Code, w.Body.String())
			}
			if r := verifyRepoCAR(t, w.Body.Bytes(), acct.SigningKey); r != before && r != after {
				t.Fatalf("CAR root %s is neither head (%s, %s)", r, before, after)
			}
		})
	}
}

// The account is deleted just before the handler reads the blocks: they are
// gone, and so is the repo. That is RepoNotFound, not a CAR without its
// root.
func TestSyncGetRepoDeletedBeforeBlockRead(t *testing.T) {
	s, acct, _ := getRepoRaceServer(t)
	arm, fired := onFirstBlockRead(t, s, "test:delete_before_block_read", func(db *gorm.DB) {
		unlock := s.lockRepoWrite(acct.Did)
		defer unlock()
		for _, q := range []string{"DELETE FROM blocks WHERE did = ?", "DELETE FROM records WHERE did = ?", "DELETE FROM repos WHERE did = ?", "DELETE FROM actors WHERE did = ?"} {
			if err := db.Session(&gorm.Session{NewDB: true}).Exec(q, acct.Did).Error; err != nil {
				t.Error(err)
			}
		}
	})
	arm()
	w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, "", nil)
	if !fired() {
		t.Fatal("hook never fired")
	}
	if w.Code != http.StatusBadRequest || errorName(w) != "RepoNotFound" {
		t.Fatalf("deleted mid-request: %d, %d bytes, error %q", w.Code, w.Body.Len(), errorName(w))
	}
}

// An account without blocks has no repo to export. One without a commit yet
// is the server error it always was. One whose head names blocks that are
// gone is a server error too, not a CAR without its root.
func TestSyncGetRepoWithoutBlocks(t *testing.T) {
	s, acct := endpointTestServer(t)
	if w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, "", nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("no commit: %d, %d bytes, error %q", w.Code, w.Body.Len(), errorName(w))
	}

	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("empty repo: %d %s", w.Code, w.Body.String())
	}
	verifyRepoCAR(t, w.Body.Bytes(), acct.SigningKey)

	if err := s.db.Exec(t.Context(), "DELETE FROM blocks WHERE did = ?", nil, acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	if w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, "", nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("head without blocks: %d, %d bytes, error %q", w.Code, w.Body.Len(), errorName(w))
	}
}

// The same race, unscripted: full exports while records are edited.
func TestSyncGetRepoDuringWrites(t *testing.T) {
	s, acct, collection := getRepoRaceServer(t)
	for i := range 16 {
		done := make(chan struct{})
		var results []*bytes.Buffer
		var codes []int
		go func() {
			defer close(done)
			for range 4 {
				w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, "", nil)
				codes = append(codes, w.Code)
				results = append(results, w.Body)
			}
		}()
		mustApply(t, s, acct.Did, Op{Type: OpTypeUpdate, Collection: collection, Rkey: strPtr("two"), Record: rmPostRecord(fmt.Sprint(i))})
		<-done
		for j, body := range results {
			if codes[j] != http.StatusOK {
				t.Fatalf("round %d: %d %s", i, codes[j], body.String())
			}
			verifyRepoCAR(t, body.Bytes(), acct.SigningKey)
		}
	}
}
