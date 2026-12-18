package server

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jcalabro/atmos/cbor"
	"gorm.io/gorm"
)

// raceRecordServer is a repo holding "stable" (never written again) and
// "two" (edited by the tests), plus enough other records for a tree several
// nodes deep, so an edit replaces interior nodes on stable's path too.
func raceRecordServer(t *testing.T) (*Server, *testAccount, string) {
	t.Helper()
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	const collection = "app.bsky.feed.post"
	ops := []Op{
		{Type: OpTypeCreate, Collection: collection, Rkey: strPtr("stable"), Record: rmPostRecord("unchanged")},
		{Type: OpTypeCreate, Collection: collection, Rkey: strPtr("two"), Record: rmPostRecord("original")},
	}
	for i := range 60 {
		ops = append(ops, Op{Type: OpTypeCreate, Collection: collection, Rkey: strPtr(fmt.Sprintf("r%03d", i)), Record: rmPostRecord(fmt.Sprint(i))})
	}
	mustApply(t, s, acct.Did, ops...)
	return s, acct, collection
}

func cidOf(t *testing.T, c interface{ String() string }) cbor.CID {
	t.Helper()
	parsed, err := cbor.ParseCIDString(c.String())
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// A write that commits after the handler has read the head, but before it
// reads the proof's blocks, deletes the old commit and the nodes the edit
// replaced. Present and absent keys must both still get a complete proof.
func TestSyncGetRecordWriteAfterHeadRead(t *testing.T) {
	for _, rkey := range []string{"stable", "missing"} {
		t.Run(rkey, func(t *testing.T) {
			s, acct, collection := raceRecordServer(t)
			want := walkMstLeaves(t, s, acct.Did)[collection+"/stable"]
			before := cidOf(t, currentRoot(t, s, acct.Did))

			// Fire on the handler's first block read: the head is read by
			// then, and none of its blocks are.
			var armed atomic.Bool
			writeDone := make(chan struct{})
			cb := func(db *gorm.DB) {
				if !strings.Contains(db.Statement.SQL.String(), "FROM blocks") || !armed.CompareAndSwap(true, false) {
					return
				}
				go func() {
					defer close(writeDone)
					mustApply(t, s, acct.Did, Op{Type: OpTypeUpdate, Collection: collection, Rkey: strPtr("two"), Record: rmPostRecord("edited")})
				}()
				// Let the write commit, unless something holds it back.
				select {
				case <-writeDone:
				case <-time.After(500 * time.Millisecond):
				}
			}
			if err := watched(s.db.Client()).Callback().Row().Before("gorm:row").Register("test:write_before_first_block", cb); err != nil {
				t.Fatal(err)
			}
			armed.Store(true)
			w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRecord?did="+acct.Did+"&collection="+collection+"&rkey="+rkey, "", nil)
			<-writeDone
			if armed.Load() {
				t.Fatal("hook never fired")
			}
			after := cidOf(t, currentRoot(t, s, acct.Did))
			if after == before {
				t.Fatal("write did not land")
			}
			if w.Code != http.StatusOK {
				t.Fatalf("getRecord across a write: %d %s", w.Code, w.Body.String())
			}
			got, _, _ := verifyRecordProofCAR(t, w.Body.Bytes(), acct.SigningKey, collection+"/"+rkey)
			if r := root(t, w.Body.Bytes()); r != before && r != after {
				t.Fatalf("proof root %s is neither head", r)
			}
			switch rkey {
			case "stable":
				if got == nil || got.String() != want.String() {
					t.Fatalf("proof shows %v, want %s", got, want)
				}
			default:
				if got != nil {
					t.Fatalf("absent key proven present: %s", got)
				}
			}
		})
	}
}

// The same race, unscripted: reads of an unchanged record and of an absent
// one while another record is edited repeatedly.
func TestSyncGetRecordDuringWrites(t *testing.T) {
	s, acct, collection := raceRecordServer(t)
	want := walkMstLeaves(t, s, acct.Did)[collection+"/stable"]
	for i := range 16 {
		done := make(chan struct{})
		type result struct {
			rkey string
			code int
			body []byte
		}
		var results []result
		go func() {
			defer close(done)
			for j := range 8 {
				rkey := "stable"
				if j%2 == 1 {
					rkey = "missing"
				}
				w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRecord?did="+acct.Did+"&collection="+collection+"&rkey="+rkey, "", nil)
				results = append(results, result{rkey, w.Code, w.Body.Bytes()})
			}
		}()
		mustApply(t, s, acct.Did, Op{Type: OpTypeUpdate, Collection: collection, Rkey: strPtr("two"), Record: rmPostRecord(fmt.Sprint(i))})
		<-done
		for _, r := range results {
			if r.code != http.StatusOK {
				t.Fatalf("round %d, %s: %d %s", i, r.rkey, r.code, r.body)
			}
			got, _, _ := verifyRecordProofCAR(t, r.body, acct.SigningKey, collection+"/"+r.rkey)
			if (r.rkey == "stable") != (got != nil) || (got != nil && got.String() != want.String()) {
				t.Fatalf("round %d, %s: proof shows %v", i, r.rkey, got)
			}
		}
	}
}

// The account is deleted after the handler has read its head: the blocks
// are gone, and so is the repo. That is RepoNotFound, not a 500.
func TestSyncGetRecordRepoDeletedMidRequest(t *testing.T) {
	s, acct, collection := raceRecordServer(t)
	var armed atomic.Bool
	cb := func(db *gorm.DB) {
		if !strings.Contains(db.Statement.SQL.String(), "FROM blocks") || !armed.CompareAndSwap(true, false) {
			return
		}
		unlock := s.lockRepoWrite(acct.Did)
		defer unlock()
		for _, q := range []string{"DELETE FROM blocks WHERE did = ?", "DELETE FROM records WHERE did = ?", "DELETE FROM repos WHERE did = ?", "DELETE FROM actors WHERE did = ?"} {
			if err := db.Session(&gorm.Session{NewDB: true}).Exec(q, acct.Did).Error; err != nil {
				t.Error(err)
			}
		}
	}
	if err := watched(s.db.Client()).Callback().Row().Before("gorm:row").Register("test:delete_before_first_block", cb); err != nil {
		t.Fatal(err)
	}
	armed.Store(true)
	w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRecord?did="+acct.Did+"&collection="+collection+"&rkey=stable", "", nil)
	if armed.Load() {
		t.Fatal("hook never fired")
	}
	if w.Code != http.StatusBadRequest || errorName(w) != "RepoNotFound" {
		t.Fatalf("deleted mid-request: %d %s", w.Code, w.Body.String())
	}
}
