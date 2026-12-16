package repocore

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
)

// TestLeafRefsMatchTreeWalk applies random batches to one tree, keeping
// LeafRefs current with Apply of the batch's NetOps as the server does, and
// checks after every batch that:
//
//   - NetOps lists each touched key once, from its value before the batch
//     to its value after, against a map model of the repo;
//   - the counts equal a fresh BuildLeafRefs of the tree;
//   - RemovedBlocks with the counts returns exactly what it returns when it
//     walks the tree;
//   - RemovedBlocks reading through the previous batch's writes, as the
//     server's cached repo does, returns the same and reads fewer blocks
//     from the store underneath.
//
// Record values come from a small pool, so many keys share a CID and the
// "still linked from another key" case is exercised constantly.
func TestLeafRefsMatchTreeWalk(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(seed, seed*7919))
			base := mst.NewMemBlockStore()
			pool := make([]cbor.CID, 12)
			for i := range pool {
				b := []byte(fmt.Sprintf("record-%d", i))
				pool[i] = cbor.ComputeCID(cbor.CodecDagCBOR, b)
				if err := base.PutBlock(pool[i], b); err != nil {
					t.Fatal(err)
				}
			}
			keys := make([]string, 60)
			for i := range keys {
				keys[i] = fmt.Sprintf("app.bsky.feed.post/%013d", i*7919%100003)
			}

			tree := mst.NewTree(base)
			data, err := tree.WriteBlocks(base)
			if err != nil {
				t.Fatal(err)
			}
			refs, err := BuildLeafRefs(tree)
			if err != nil {
				t.Fatal(err)
			}
			prevCommit := cbor.ComputeCID(cbor.CodecDagCBOR, []byte("commit-0"))
			sawShared, sawRemovedLeaf := false, false
			counter := &countingStore{BlockStore: base}
			var lastWrote map[cbor.CID][]byte
			var readsPlain, readsCached int
			model := map[string]cbor.CID{}
			sawRepeat := false

			for batch := 1; batch <= 150; batch++ {
				rbs := recording_blockstore.New(counter)
				tree = mst.LoadTree(rbs, data)
				var ops []*Op
				prevModel := maps.Clone(model)
				var touched []string
				for range 1 + rng.IntN(8) {
					k := keys[rng.IntN(len(keys))]
					var v *cbor.CID
					if rng.IntN(3) > 0 {
						c := pool[rng.IntN(len(pool))]
						v = &c
						model[k] = c
					} else {
						delete(model, k)
					}
					op, err := ApplyOp(tree, k, v)
					if err != nil {
						t.Fatal(err)
					}
					ops = append(ops, op)
					if slices.Contains(touched, k) {
						sawRepeat = true
					} else {
						touched = append(touched, k)
					}
				}
				ops = NetOps(ops)
				if len(ops) != len(touched) {
					t.Fatalf("batch %d: NetOps has %d ops for %d keys", batch, len(ops), len(touched))
				}
				for i, op := range ops {
					if op.Path != touched[i] {
						t.Fatalf("batch %d: NetOps op %d is %s, want %s", batch, i, op.Path, touched[i])
					}
					for _, side := range []struct {
						got *cbor.CID
						m   map[string]cbor.CID
					}{{op.Prev, prevModel}, {op.Value, model}} {
						want, ok := side.m[op.Path]
						if (side.got != nil) != ok || (ok && *side.got != want) {
							t.Fatalf("batch %d: NetOps %s prev %v value %v, model before %v after %v", batch, op.Path, op.Prev, op.Value, prevModel[op.Path], model[op.Path])
						}
					}
				}
				newData, err := tree.WriteBlocks(rbs)
				if err != nil {
					t.Fatal(err)
				}
				newCommit := cbor.ComputeCID(cbor.CodecDagCBOR, []byte(fmt.Sprintf("commit-%d", batch)))

				refs.Apply(ops)
				want, err := BuildLeafRefs(tree)
				if err != nil {
					t.Fatal(err)
				}
				if !maps.Equal(refs, want) {
					t.Fatalf("batch %d: incremental refs %v, tree has %v", batch, refs, want)
				}
				for _, n := range want {
					if n > 1 {
						sawShared = true
					}
				}

				walked, err := RemovedBlocks(rbs, tree, nil, data, newData, prevCommit, newCommit, ops)
				if err != nil {
					t.Fatal(err)
				}
				counted, err := RemovedBlocks(rbs, tree, refs, data, newData, prevCommit, newCommit, ops)
				if err != nil {
					t.Fatal(err)
				}
				before := counter.reads
				if _, err := RemovedBlocks(rbs, tree, refs, data, newData, prevCommit, newCommit, ops); err != nil {
					t.Fatal(err)
				}
				readsPlain += counter.reads - before
				rbs.ReadThrough(lastWrote)
				before = counter.reads
				cached, err := RemovedBlocks(rbs, tree, refs, data, newData, prevCommit, newCommit, ops)
				if err != nil {
					t.Fatal(err)
				}
				readsCached += counter.reads - before
				lastWrote = map[cbor.CID][]byte{}
				for _, b := range rbs.GetWriteLog() {
					lastWrote[b.CID] = b.Data
				}

				slices.SortFunc(walked, func(a, b cbor.CID) int { return strings.Compare(a.String(), b.String()) })
				slices.SortFunc(counted, func(a, b cbor.CID) int { return strings.Compare(a.String(), b.String()) })
				slices.SortFunc(cached, func(a, b cbor.CID) int { return strings.Compare(a.String(), b.String()) })
				if !slices.Equal(walked, counted) {
					t.Fatalf("batch %d: RemovedBlocks with refs %v, walking %v", batch, counted, walked)
				}
				if !slices.Equal(walked, cached) {
					t.Fatalf("batch %d: RemovedBlocks reading through the last writes %v, without %v", batch, cached, walked)
				}
				for _, c := range walked {
					if slices.Contains(pool, c) {
						sawRemovedLeaf = true
					}
				}
				data, prevCommit = newData, newCommit
			}
			if readsCached >= readsPlain {
				t.Fatalf("reading through the last writes read %d blocks from the store, without it %d", readsCached, readsPlain)
			}
			if !sawShared || !sawRemovedLeaf || !sawRepeat {
				t.Fatalf("generator too weak: shared leaves %v, removed leaves %v, repeated keys %v", sawShared, sawRemovedLeaf, sawRepeat)
			}
		})
	}
}

// countingStore counts GetBlock calls that reach the store.
type countingStore struct {
	mst.BlockStore
	reads int
}

func (s *countingStore) GetBlock(c cbor.CID) ([]byte, error) {
	s.reads++
	return s.BlockStore.GetBlock(c)
}
