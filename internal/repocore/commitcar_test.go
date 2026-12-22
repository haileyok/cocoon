package repocore

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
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

// The blocks come in the reference's order: new tree nodes, each before the ones
// below it, the records as they were written, the commit, and then the
// unchanged nodes that complete the proof.
func TestCommitCAROrder(t *testing.T) {
	key, err := crypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	store := mst.NewMemBlockStore()
	record := func(bs mst.BlockStore, i int) cbor.CID {
		data := []byte{0xa1, 0x61, 'n', 0x18, byte(100 + i)}
		c := cbor.ComputeCID(cbor.CodecDagCBOR, data)
		if err := bs.PutBlock(c, data); err != nil {
			t.Fatal(err)
		}
		return c
	}
	tree := mst.NewTree(store)
	for i := range 40 {
		if err := tree.Insert(fmt.Sprintf("com.example.note/%03d", i*2), record(store, i)); err != nil {
			t.Fatal(err)
		}
	}
	clock := atmos.NewTIDClock(0)
	const did = "did:plc:abcdefghijklmnopqrstuvwx"
	if _, _, err := CommitTree(store, tree, did, clock.Next().String(), key); err != nil {
		t.Fatal(err)
	}
	root, err := tree.RootCID()
	if err != nil {
		t.Fatal(err)
	}

	bs := recording_blockstore.New(store)
	tree = mst.LoadTree(bs, root)
	var ops []*Op
	records := map[cbor.CID]int{}
	for i, path := range []string{"com.example.note/071", "com.example.note/003"} {
		c := record(bs, 50+i)
		if err := tree.Insert(path, c); err != nil {
			t.Fatal(err)
		}
		records[c] = i
		ops = append(ops, &Op{Path: path, Value: &c})
	}
	commit, data, err := CommitTree(bs, tree, did, clock.Next().String(), key)
	if err != nil {
		t.Fatal(err)
	}
	car, err := CommitCAR(bs, commit, data, ops, nil)
	if err != nil {
		t.Fatal(err)
	}

	r, err := carutil.NewReader(bytes.NewReader(car))
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	named := map[cbor.CID]bool{data: true}
	for {
		b, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		kind := "node"
		if i, ok := records[b.CID]; ok {
			kind = fmt.Sprint("record ", i)
		} else if b.CID == commit {
			kind = "commit"
		} else {
			if !named[b.CID] {
				t.Errorf("node %s comes before the one above it", b.CID)
			}
			node, err := mst.DecodeNodeData(b.Data)
			if err != nil {
				t.Fatal(err)
			}
			if node.Left.HasVal() {
				named[node.Left.Val()] = true
			}
			for _, e := range node.Entries {
				if e.Right.HasVal() {
					named[e.Right.Val()] = true
				}
			}
		}
		if len(order) == 0 || kind != "node" || order[len(order)-1] != "node" {
			order = append(order, kind)
		}
	}
	if got := strings.Join(order, ", "); got != "node, record 0, record 1, commit" {
		t.Errorf("order: %s", got)
	}
}

// A commit with no ops, over an unchanged tree, still carries the tree's
// root: without it indigo cannot load the tree to verify the commit.
// applyWrites refuses an empty batch before it gets here, so this is
// checked on CommitCAR itself.
func TestCommitCARZeroOpsCarriesRoot(t *testing.T) {
	const did = "did:plc:abcdefghijklmnopqrstuvwx"
	key, err := crypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	store := mst.NewMemBlockStore()
	rec := []byte{0xa1, 0x64, 't', 'e', 'x', 't', 0x61, 'x'}
	rc := cbor.ComputeCID(cbor.CodecDagCBOR, rec)
	if err := store.PutBlock(rc, rec); err != nil {
		t.Fatal(err)
	}
	tree := mst.NewTree(store)
	if err := tree.Insert("app.bsky.feed.post/3laaaaaaaaa2x", rc); err != nil {
		t.Fatal(err)
	}
	clock := atmos.NewTIDClock(0)
	prevRev := clock.Next().String()
	if _, _, err := CommitTree(store, tree, did, prevRev, key); err != nil {
		t.Fatal(err)
	}
	prevData, err := tree.RootCID()
	if err != nil {
		t.Fatal(err)
	}

	rbs := recording_blockstore.New(store)
	tree = mst.LoadTree(rbs, prevData)
	rev := clock.Next().String()
	commit, data, err := CommitTree(rbs, tree, did, rev, key)
	if err != nil {
		t.Fatal(err)
	}
	car, err := CommitCAR(rbs, commit, data, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	link := lextypes.LexCIDLink{Link: prevData.String()}
	msg := &comatproto.SyncSubscribeRepos_Commit{
		Repo: did, Rev: rev, Since: gt.Some(prevRev), Time: "2026-12-16T00:00:00.000Z",
		Commit: lextypes.LexCIDLink{Link: commit.String()}, PrevData: gt.Some(link), Blocks: car,
	}
	inv, err := async.InvertCommit(msg)
	if err != nil {
		t.Fatalf("atmos InvertCommit: %v", err)
	}
	if inv != prevData {
		t.Fatalf("atmos inverted root %s, prevData %s", inv, prevData)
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
		t.Fatalf("indigo VerifyCommitMessage: %v", err)
	}
}
