package repocore

import (
	"bytes"
	"context"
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

	"github.com/haileyok/cocoon/recording_blockstore"
)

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
