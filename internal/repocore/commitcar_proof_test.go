package repocore

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/bluesky-social/indigo/api/atproto"
	irepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/api/lextypes"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
	async "github.com/jcalabro/atmos/sync"
	"github.com/jcalabro/gt"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/recording_blockstore"
)

// Relays undo a commit's ops on the nodes it carries, so any batch on any tree
// has to carry enough of them. As the reference's covering proof does, it also
// carries the way to the keys on either side of each written one.
func TestCommitCARProof(t *testing.T) {
	key, err := crypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	const did = "did:plc:abcdefghijklmnopqrstuvwx"
	rng := rand.New(rand.NewPCG(1, 2))
	for run := range 1000 {
		store := mst.NewMemBlockStore()
		n := 0
		record := func(bs mst.BlockStore) cbor.CID {
			n++
			data := []byte{0xa1, 0x61, 'n', 0x1a, byte(run >> 8), byte(run), byte(n >> 8), byte(n)}
			c := cbor.ComputeCID(cbor.CodecDagCBOR, data)
			if err := bs.PutBlock(c, data); err != nil {
				t.Fatal(err)
			}
			return c
		}
		space := 4 + rng.IntN(400)
		path := func() string { return fmt.Sprintf("com.example.note/%04d", rng.IntN(space)) }
		have := map[string]bool{}
		tree := mst.NewTree(store)
		for range 1 + rng.IntN(space) {
			p := path()
			have[p] = true
			if err := tree.Insert(p, record(store)); err != nil {
				t.Fatal(err)
			}
		}
		clock := atmos.NewTIDClock(0)
		since := clock.Next().String()
		_, prev, err := CommitTree(store, tree, did, since, key)
		if err != nil {
			t.Fatal(err)
		}

		bs := recording_blockstore.New(store)
		tree = mst.LoadTree(bs, prev)
		written := map[string]bool{}
		var ops []*Op
		for range 1 + rng.IntN(1+rng.IntN(12)) {
			p := path()
			if written[p] {
				continue
			}
			written[p] = true
			var val *cbor.CID
			if !have[p] || rng.IntN(2) == 0 {
				c := record(bs)
				val = &c
			}
			op, err := ApplyOp(tree, p, val)
			if err != nil {
				t.Fatal(err)
			}
			have[p] = val != nil
			ops = append(ops, op)
		}
		rev := clock.Next().String()
		commit, data, err := CommitTree(bs, tree, did, rev, key)
		if err != nil {
			t.Fatal(err)
		}
		car, err := CommitCAR(bs, commit, data, ops, nil)
		if err != nil {
			t.Fatal(err)
		}

		link := func(c cbor.CID) lextypes.LexCIDLink { return lextypes.LexCIDLink{Link: c.String()} }
		msg := &comatproto.SyncSubscribeRepos_Commit{
			Repo: did, Rev: rev, Since: gt.Some(since), Time: "2026-12-17T00:00:00.000Z",
			Commit: link(commit), PrevData: gt.Some(link(prev)), Blocks: car,
		}
		for _, op := range ops {
			o := comatproto.SyncSubscribeRepos_RepoOp{Path: op.Path, Action: "create"}
			if op.Prev != nil {
				o.Action, o.Prev = "update", gt.Some(link(*op.Prev))
			}
			if op.Value != nil {
				o.CID = gt.Some(link(*op.Value))
			} else {
				o.Action = "delete"
			}
			msg.Ops = append(msg.Ops, o)
		}
		if got, err := async.InvertCommit(msg); err != nil || got != prev {
			t.Fatalf("run %d, %d ops: atmos inverts to %s, %v; want %s", run, len(ops), got, err, prev)
		}
		raw, err := msg.MarshalCBOR()
		if err != nil {
			t.Fatal(err)
		}
		var old atproto.SyncSubscribeRepos_Commit
		if err := old.UnmarshalCBOR(bytes.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
		if _, err := irepo.VerifyCommitMessage(context.Background(), &old); err != nil {
			t.Fatalf("run %d, %d ops: indigo: %v", run, len(ops), err)
		}

		sent := map[cbor.CID]bool{}
		r, err := carutil.NewReader(bytes.NewReader(car))
		for err == nil {
			var b carutil.Block
			if b, err = r.Next(); err == nil {
				sent[b.CID] = true
			}
		}
		if err != io.EOF {
			t.Fatal(err)
		}
		maps.DeleteFunc(have, func(_ string, there bool) bool { return !there })
		keys := slices.Sorted(maps.Keys(have))
		for _, op := range ops {
			at, found := slices.BinarySearch(keys, op.Path)
			near := []int{at - 1, at}
			if found {
				near = append(near, at+1)
			}
			for _, i := range near {
				if i < 0 || i >= len(keys) {
					continue
				}
				nodes, _, err := PathNodes(bs, data, keys[i])
				if err != nil {
					t.Fatal(err)
				}
				for _, c := range nodes {
					if !sent[c] {
						t.Fatalf("run %d: %s was written, and the commit lacks node %s on the way to %s", run, op.Path, c, keys[i])
					}
				}
			}
		}
	}
}
