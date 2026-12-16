package server

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/repo"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos"
)

// TestReproRelayDeleteFuzz drives single-record deletes across a variety of
// tree shapes (sizes, key distributions, collection prefixes), verifying the
// relay's hard requirement that each incremental CAR contains the advertised
// commit block. MST inversion is best-effort in the relay and must not require
// embedding every clean subtree in each event.
func TestReproRelayDeleteFuzz(t *testing.T) {
	collections := []string{
		"app.bsky.feed.post",
		"app.bsky.graph.follow",
		"app.bsky.feed.like",
		"com.example.custom",
	}

	for _, n := range []int{3, 5, 8, 13, 21, 34, 55, 89, 144, 233} {
		n := n
		t.Run(fmt.Sprintf("n=%d", n), func(t *testing.T) {
			s := newTestServer(t)
			s.evtman = s.newTestEvtman(t)
			s.repoman = NewRepoMan(s)
			acct := s.createTestAccount(t, "alice.pds.test")
			s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
			did := acct.Did

			// spread records across collections with TID rkeys; varying the
			// collection prefix varies MST heights and tree shapes
			clk := atmos.NewTIDClock(0)
			type keyRef struct {
				collection string
				rkey       string
			}
			var keys []keyRef
			ops := make([]Op, 0, n)
			for i := 0; i < n; i++ {
				kr := keyRef{collection: collections[i%len(collections)], rkey: clk.Next().String()}
				keys = append(keys, kr)
				ops = append(ops, Op{
					Type:       OpTypeCreate,
					Collection: kr.collection,
					Rkey:       &kr.rkey,
					Record:     typedRecord(kr.collection, fmt.Sprintf("post %d", i)),
				})
			}
			// a batch holds at most maxWrites ops
			for len(ops) > 0 {
				k := min(len(ops), maxWrites)
				mustApply(t, s, did, ops[:k]...)
				ops = ops[k:]
			}

			evts, cancel, err := s.evtman.Subscribe(context.Background(), "test", func(*firehose.Event) bool { return true }, nil)
			if err != nil {
				t.Fatalf("subscribe: %v", err)
			}
			defer cancel()

			recv := func() *comatproto.SyncSubscribeRepos_Commit {
				t.Helper()
				select {
				case e := <-evts:
					if e.RepoCommit == nil {
						t.Fatalf("expected #commit, got %+v", e)
					}
					return toIndigoCommit(t, e.RepoCommit)
				case <-time.After(3 * time.Second):
					t.Fatal("timed out waiting for #commit event")
					return nil
				}
			}

			// delete in an interleaved order (different collection round-robin)
			// so different subtree shapes are hit on the way down
			for i := 0; i < n; i++ {
				kr := keys[(i*7)%n]
				mustApply(t, s, did, Op{
					Type:       OpTypeDelete,
					Collection: kr.collection,
					Rkey:       &kr.rkey,
				})
				evt := recv()
				commit, commitCID, err := repo.LoadCommitFromCAR(context.Background(), bytes.NewReader(evt.Blocks))
				if err != nil {
					t.Fatalf("n=%d i=%d: relay could not load commit for delete of %s/%s (rev %s): %v",
						n, i, kr.collection, kr.rkey, evt.Rev, err)
				}
				eventCommitCID := cid.Cid(evt.Commit)
				if *commitCID != eventCommitCID || commit.DID != did || commit.Rev != evt.Rev {
					t.Fatalf("event/commit mismatch: cid=%s/%s did=%s/%s rev=%s/%s",
						commitCID, eventCommitCID, commit.DID, did, commit.Rev, evt.Rev)
				}
			}
		})
	}
}
