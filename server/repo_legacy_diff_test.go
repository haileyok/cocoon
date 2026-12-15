package server

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"

	atp "github.com/bluesky-social/indigo/atproto/repo"
	imst "github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/bluesky-social/indigo/events"
	"github.com/haileyok/cocoon/internal/atmoscompat/legacyrepo"
	"github.com/haileyok/cocoon/internal/ipfscompat"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/ipfs/go-cid"
	blockstore "github.com/ipfs/go-ipfs-blockstore"
	"github.com/jcalabro/atmos/cbor"
	amst "github.com/jcalabro/atmos/mst"
)

// ipfsAsAtmos reads a go-ipfs blockstore as an atmos block store.
type ipfsAsAtmos struct{ bs blockstore.Blockstore }

func (s ipfsAsAtmos) GetBlock(c cbor.CID) ([]byte, error) {
	blk, err := s.bs.Get(context.Background(), ipfscompat.ToIPFS(c))
	if err != nil {
		return nil, fmt.Errorf("%w: %s", amst.ErrBlockNotFound, err)
	}
	return blk.RawData(), nil
}

func (s ipfsAsAtmos) PutBlock(cbor.CID, []byte) error { return fmt.Errorf("read only") }

// TestApplyWritesMatchesLegacy runs random batches through the server's
// real applyWrites and, on a separate in-memory store, through the frozen
// legacy applyWrites, from the same empty repo. Commits differ (revs and
// signatures are the server's own), so it compares what both must agree
// on, every batch:
//
//   - the record CIDs applyWrites returns and the legacy record CIDs;
//   - the #commit's ops (action, path, cid, prev) and the legacy ops;
//   - the tree: the same leaves always, and the same MST root unless the
//     legacy tree has an untrimmed root (the known indigo bug, where the
//     server's canonical tree is the right one);
//   - the #commit verifies with indigo's relay check.
func TestApplyWritesMatchesLegacy(t *testing.T) {
	s, acct := newRepairServer(t)
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	ctx := context.Background()
	evts, cancel, err := s.evtman.Subscribe(ctx, "test", func(*events.XRPCStreamEvent) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	ldb := legacyrepo.NewStore()
	lhead, _, err := legacyrepo.Genesis(ctx, ldb, acct.Did, acct.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	lrepo, err := legacyrepo.OpenRepo(ctx, ldb, lhead, acct.Did)
	if err != nil {
		t.Fatal(err)
	}
	lstore := ipfsAsAtmos{bs: ldb}

	r := rand.New(rand.NewSource(7))
	var keys []string
	for i := range 48 {
		keys = append(keys, fmt.Sprintf("k%04d", i))
	}
	live := map[string]bool{}
	var batches, sameRoot, untrimmed, verified int
	n := 400
	if testing.Short() {
		n = 60
	}
	for i := range n {
		deleteBias := 0.15
		if (i/50)%2 == 1 {
			deleteBias = 0.8 // empty the repo now and then
		}
		var ops []Op
		var lw []legacyrepo.Write
		used := map[string]bool{}
		// Now and then empty the repo, alone or with creates in the same
		// batch: the two ways indigo left an untrimmed root.
		if i%20 == 19 {
			var all []string
			for rk := range live {
				all = append(all, rk)
			}
			// Highest key last, so the root holds only it when it goes.
			sort.Slice(all, func(a, b int) bool {
				ha := imst.HeightForKey([]byte("app.bsky.feed.post/" + all[a]))
				hb := imst.HeightForKey([]byte("app.bsky.feed.post/" + all[b]))
				return ha < hb || (ha == hb && all[a] < all[b])
			})
			for _, rk := range all {
				used[rk] = true
				ops = append(ops, Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr(rk)})
				lw = append(lw, legacyrepo.Write{Path: "app.bsky.feed.post/" + rk})
				delete(live, rk)
			}
		}
		for range 1 + r.Intn(5) {
			rk := keys[r.Intn(len(keys))]
			if used[rk] {
				continue
			}
			used[rk] = true
			path := "app.bsky.feed.post/" + rk
			if live[rk] && (r.Float64() < deleteBias) {
				ops = append(ops, Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr(rk)})
				lw = append(lw, legacyrepo.Write{Path: path})
				delete(live, rk)
				continue
			}
			rec := rmPostRecord(fmt.Sprintf("%d-%d", i, r.Int()))
			b, err := lexdata.EncodeCBOR(map[string]any(*rec))
			if err != nil {
				t.Fatal(err)
			}
			typ := OpTypeCreate
			if live[rk] {
				typ = OpTypeUpdate
			}
			ops = append(ops, Op{Type: typ, Collection: "app.bsky.feed.post", Rkey: strPtr(rk), Record: rec})
			lw = append(lw, legacyrepo.Write{Path: path, Record: b})
			live[rk] = true
		}

		lres, err := legacyrepo.Apply(ctx, ldb, lrepo, lhead, lw, acct.SigningKey)
		if err != nil {
			t.Fatalf("batch %d legacy: %v", i, err)
		}
		if err := legacyrepo.Persist(ctx, ldb, lres); err != nil {
			t.Fatal(err)
		}
		lhead = lres.Commit

		urepo, err := s.getRepoActorByDid(ctx, acct.Did)
		if err != nil {
			t.Fatal(err)
		}
		results, err := s.repoman.applyWrites(ctx, urepo.Repo, ops, nil, nil)
		if err != nil {
			t.Fatalf("batch %d applyWrites: %v", i, err)
		}
		batches++

		// Record CIDs.
		for j, w := range lw {
			if w.Record == nil {
				continue
			}
			want := cbor.ComputeCID(cbor.CodecDagCBOR, w.Record).String()
			if results[j].Cid == nil || *results[j].Cid != want {
				t.Fatalf("batch %d write %d: record cid %v, legacy %s", i, j, results[j].Cid, want)
			}
		}

		evt := nextEvent(t, evts)
		if evt.RepoCommit == nil {
			t.Fatalf("batch %d: want #commit, got %+v", i, evt)
		}
		// Ops.
		var got, want []string
		for _, op := range evt.RepoCommit.Ops {
			var c, p string
			if op.Cid != nil {
				c = cid.Cid(*op.Cid).String()
			}
			if op.Prev != nil {
				p = cid.Cid(*op.Prev).String()
			}
			got = append(got, op.Action+" "+op.Path+" "+c+" "+p)
		}
		for _, op := range lres.Ops {
			var action, c, p string
			switch {
			case op.IsCreate():
				action = "create"
			case op.IsUpdate():
				action = "update"
			case op.IsDelete():
				action = "delete"
			default:
				continue
			}
			if op.Value != nil {
				c = op.Value.String()
			}
			if op.Prev != nil {
				p = op.Prev.String()
			}
			want = append(want, action+" "+op.Path+" "+c+" "+p)
		}
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("batch %d ops:\nserver %v\nlegacy %v", i, got, want)
		}
		if _, err := atp.VerifyCommitMessage(ctx, evt.RepoCommit); err != nil {
			t.Fatalf("batch %d: relay verification: %v", i, err)
		}
		verified++

		// The tree.
		bs := s.getBlockstore(ctx, acct.Did)
		sc, err := readRepoCommit(bs, toAtmos(t, currentRoot(t, s, acct.Did)))
		if err != nil {
			t.Fatal(err)
		}
		scheck, err := repocore.CheckTree(bs, sc.Data)
		if err != nil {
			t.Fatal(err)
		}
		if scheck.NeedsRepair() {
			t.Fatalf("batch %d: the server wrote a tree that needs repair: %v", i, scheck.Problems())
		}
		ldata := toAtmos(t, lres.Signed.Data)
		lcheck, err := repocore.CheckTree(lstore, ldata)
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(lcheck.Leaves) != fmt.Sprint(scheck.Leaves) {
			t.Fatalf("batch %d: leaves differ:\nserver %v\nlegacy %v", i, scheck.Leaves, lcheck.Leaves)
		}
		switch {
		case ldata == sc.Data:
			sameRoot++
		case lcheck.UntrimmedRoot && !lcheck.NonMaximalPrefix && len(lcheck.InvalidKeys) == 0:
			untrimmed++
		default:
			t.Fatalf("batch %d: MST root server %s, legacy %s (legacy problems %v)", i, sc.Data, ldata, lcheck.Problems())
		}
	}
	t.Logf("%d batches: %d same MST root, %d legacy untrimmed roots (server canonical, same leaves), %d #commits verified",
		batches, sameRoot, untrimmed, verified)
	if verified != batches || sameRoot == 0 {
		t.Fatalf("verified %d of %d, %d same roots", verified, batches, sameRoot)
	}
	if !testing.Short() && untrimmed == 0 {
		t.Fatal("the seed no longer reaches a legacy untrimmed root")
	}
}
