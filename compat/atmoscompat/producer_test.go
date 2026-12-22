package atmoscompat

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"sort"
	"testing"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	irepo "github.com/bluesky-social/indigo/atproto/repo"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	"github.com/jcalabro/atmos"
	acomatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/api/lextypes"
	acar "github.com/jcalabro/atmos/car"
	acbor "github.com/jcalabro/atmos/cbor"
	acrypto "github.com/jcalabro/atmos/crypto"
	amst "github.com/jcalabro/atmos/mst"
	arepo "github.com/jcalabro/atmos/repo"
	async "github.com/jcalabro/atmos/sync"
	"github.com/jcalabro/gt"
)

// recStore records every block read (old-tree nodes the edit touched) and
// written, the way cocoon's recording_blockstore will in Step 5.
type recStore struct {
	inner amst.BlockStore
	reads map[acbor.CID][]byte
	puts  map[acbor.CID][]byte
}

func (r *recStore) GetBlock(c acbor.CID) ([]byte, error) {
	b, err := r.inner.GetBlock(c)
	if err == nil {
		r.reads[c] = b
	}
	return b, err
}

func (r *recStore) PutBlock(c acbor.CID, b []byte) error {
	r.puts[c] = b
	return r.inner.PutBlock(c, b)
}

// Sync 1.1 #commit events built with atmos's public MST API and a recording
// blockstore pass both indigo's VerifyCommitMessage and atmos's InvertCommit,
// provided every touched key is read back after the edits. The negative
// control drops the recorded reads and must break inversion.
func TestAtmosProducedCommitsVerify(t *testing.T) {
	rounds := trials(2000, testing.Short())
	t.Run("with-reads", func(t *testing.T) {
		if ok, bad := runProducer(t, false, rounds); bad != 0 {
			t.Fatalf("%d of %d commits failed verification", bad, ok+bad)
		}
	})
	t.Run("negative-control-drop-reads", func(t *testing.T) {
		if _, bad := runProducer(t, true, rounds); bad == 0 {
			t.Fatal("dropping read blocks should break inversion")
		}
	})
}

func runProducer(t *testing.T, dropReads bool, rounds int) (okN, badN int) {
	t.Helper()
	ctx := context.Background()
	r := rand.New(rand.NewSource(42))
	key, err := acrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	did := "did:plc:abcdefghijklmnopqrstuvwx"
	store := amst.NewMemBlockStore()
	clock := atmos.NewTIDClock(0)
	tree := amst.NewTree(store)
	live := map[string]acbor.CID{}
	putRecord := func(text string) (acbor.CID, []byte) {
		rec, err := acbor.Marshal(map[string]any{"$type": "app.bsky.feed.post", "text": text})
		if err != nil {
			t.Fatal(err)
		}
		c := acbor.ComputeCID(acbor.CodecDagCBOR, rec)
		if err := store.PutBlock(c, rec); err != nil {
			t.Fatal(err)
		}
		return c, rec
	}
	for i := range 300 {
		k := "app.bsky.feed.post/" + string(clock.Next())
		c, _ := putRecord(fmt.Sprint(i))
		if err := tree.Insert(k, c); err != nil {
			t.Fatal(err)
		}
		live[k] = c
	}
	root, err := tree.WriteBlocks(store)
	if err != nil {
		t.Fatal(err)
	}
	prevRev := string(clock.Next())

	for round := range rounds {
		rs := &recStore{inner: store, reads: map[acbor.CID][]byte{}, puts: map[acbor.CID][]byte{}}
		tr := amst.LoadTree(rs, root)
		var ops []*comatproto.SyncSubscribeRepos_RepoOp
		var aops []acomatproto.SyncSubscribeRepos_RepoOp
		recBlocks := map[acbor.CID][]byte{}
		touched := map[string]bool{}
		for j := range 1 + r.Intn(6) {
			var k string
			action := []string{"create", "update", "delete"}[r.Intn(3)]
			if action != "create" {
				// Pick deterministically (map order is random) so a seed
				// reproduces the same run.
				var candidates []string
				for kk := range live {
					if !touched[kk] {
						candidates = append(candidates, kk)
					}
				}
				if len(candidates) > 0 {
					sort.Strings(candidates)
					k = candidates[r.Intn(len(candidates))]
				}
				if k == "" {
					action = "create"
				}
			}
			if action == "create" {
				k = "app.bsky.feed.post/" + string(clock.Next())
			}
			touched[k] = true
			op := &comatproto.SyncSubscribeRepos_RepoOp{Action: action, Path: k}
			aop := acomatproto.SyncSubscribeRepos_RepoOp{Action: action, Path: k}
			if action != "create" {
				p := lexutil.LexLink(toI(live[k]))
				op.Prev = &p
				aop.Prev = gt.Some(lextypes.LexCIDLink{Link: live[k].String()})
			}
			if action == "delete" {
				if err := tr.Remove(k); err != nil {
					t.Fatal(err)
				}
				delete(live, k)
			} else {
				c, rec := putRecord(fmt.Sprint(round, j))
				recBlocks[c] = rec
				if err := tr.Insert(k, c); err != nil {
					t.Fatal(err)
				}
				live[k] = c
				l := lexutil.LexLink(toI(c))
				op.Cid = &l
				aop.CID = gt.Some(lextypes.LexCIDLink{Link: c.String()})
			}
			ops = append(ops, op)
			aops = append(aops, aop)
		}
		// Load every node on the touched paths so their reads are recorded.
		for k := range touched {
			if _, err := tr.Get(k); err != nil {
				t.Fatal(err)
			}
		}
		newData, err := tr.WriteBlocks(rs)
		if err != nil {
			t.Fatal(err)
		}
		rev := string(clock.Next())
		cm := &arepo.Commit{DID: did, Version: 3, Data: newData, Rev: rev}
		if err := cm.Sign(key); err != nil {
			t.Fatal(err)
		}
		cb, err := cm.EncodeCBOR()
		if err != nil {
			t.Fatal(err)
		}
		ccid := acbor.ComputeCID(acbor.CodecDagCBOR, cb)
		if err := store.PutBlock(ccid, cb); err != nil {
			t.Fatal(err)
		}

		blocks := []acar.Block{{CID: ccid, Data: cb}}
		seen := map[acbor.CID]bool{ccid: true}
		add := func(m map[acbor.CID][]byte) {
			for c, b := range m {
				if !seen[c] {
					seen[c] = true
					blocks = append(blocks, acar.Block{CID: c, Data: b})
				}
			}
		}
		add(rs.puts)
		add(recBlocks)
		if !dropReads {
			add(rs.reads)
		}
		var carBuf bytes.Buffer
		if err := acar.WriteAll(&carBuf, []acbor.CID{ccid}, blocks); err != nil {
			t.Fatal(err)
		}

		prevData := lexutil.LexLink(toI(root))
		msg := &comatproto.SyncSubscribeRepos_Commit{Repo: did, Rev: rev, Since: &prevRev, Seq: int64(round + 1),
			Time: "2026-12-14T00:00:00.000Z", Commit: lexutil.LexLink(toI(ccid)), PrevData: &prevData,
			Blocks: carBuf.Bytes(), Blobs: []lexutil.LexLink{}, Ops: ops}
		_, ierr := irepo.VerifyCommitMessage(ctx, msg)

		amsg := &acomatproto.SyncSubscribeRepos_Commit{Repo: did, Rev: rev, Since: gt.Some(prevRev), Time: msg.Time,
			Commit: lextypes.LexCIDLink{Link: ccid.String()}, PrevData: gt.Some(lextypes.LexCIDLink{Link: root.String()}),
			Blocks: carBuf.Bytes(), Ops: aops}
		inv, aerr := async.InvertCommit(amsg)
		if aerr == nil && !inv.Equal(root) {
			aerr = fmt.Errorf("atmos inverted root %s != prevData %s", inv, root)
		}
		if ierr != nil || aerr != nil {
			badN++
			if !dropReads && badN <= 3 {
				t.Logf("round %d: indigo=%v atmos=%v", round, ierr, aerr)
			}
		} else {
			okN++
		}
		root, prevRev = newData, rev
	}
	return okN, badN
}
