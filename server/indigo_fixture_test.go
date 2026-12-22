package server

import (
	"bytes"
	"context"
	"fmt"

	atp "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/repo/mst"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	blockstore "github.com/ipfs/go-ipfs-blockstore"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/multiformats/go-multihash"
)

// The import fixtures are built with indigo, independently of the atmos code
// under test, so import keeps accepting repositories another implementation
// wrote. These are the indigo-based helpers cocoon used before Step 5.

func signCommit(c *atp.Commit, key atcrypto.PrivateKey) error {
	unsigned, err := c.UnsignedBytes()
	if err != nil {
		return err
	}
	sig, err := key.HashAndSign(unsigned)
	if err != nil {
		return err
	}
	c.Sig = sig
	return nil
}

func indigoCommitRepo(ctx context.Context, bs blockstore.Blockstore, r *atp.Repo, signingKey []byte) (cid.Cid, string, error) {
	if _, err := r.MST.WriteDiffBlocks(ctx, bs); err != nil {
		return cid.Undef, "", fmt.Errorf("writing MST blocks: %w", err)
	}
	commit, err := r.Commit()
	if err != nil {
		return cid.Undef, "", fmt.Errorf("creating commit: %w", err)
	}
	privkey, err := atcrypto.ParsePrivateK256(signingKey)
	if err != nil {
		return cid.Undef, "", fmt.Errorf("parsing signing key: %w", err)
	}
	if err := signCommit(commit, privkey); err != nil {
		return cid.Undef, "", fmt.Errorf("signing commit: %w", err)
	}
	buf := new(bytes.Buffer)
	if err := commit.MarshalCBOR(buf); err != nil {
		return cid.Undef, "", fmt.Errorf("marshaling commit: %w", err)
	}
	commitCid, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(buf.Bytes())
	if err != nil {
		return cid.Undef, "", fmt.Errorf("computing commit CID: %w", err)
	}
	blk, err := blocks.NewBlockWithCid(buf.Bytes(), commitCid)
	if err != nil {
		return cid.Undef, "", fmt.Errorf("creating commit block: %w", err)
	}
	if err := bs.Put(ctx, blk); err != nil {
		return cid.Undef, "", fmt.Errorf("writing commit block: %w", err)
	}
	return commitCid, commit.Rev, nil
}

func indigoPutRecordBlock(ctx context.Context, bs blockstore.Blockstore, rec *MarshalableMap) (cid.Cid, error) {
	buf := new(bytes.Buffer)
	if err := rec.MarshalCBOR(buf); err != nil {
		return cid.Undef, err
	}
	c, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(buf.Bytes())
	if err != nil {
		return cid.Undef, err
	}
	blk, err := blocks.NewBlockWithCid(buf.Bytes(), c)
	if err != nil {
		return cid.Undef, err
	}
	if err := bs.Put(ctx, blk); err != nil {
		return cid.Undef, err
	}
	return c, nil
}

func collectTreeBlocks(n *mst.Node, nodes map[cid.Cid]struct{}, leaves map[cid.Cid]struct{}) {
	if n == nil {
		return
	}
	if n.CID != nil {
		nodes[*n.CID] = struct{}{}
	}
	for _, e := range n.Entries {
		if e.Child != nil {
			collectTreeBlocks(e.Child, nodes, leaves)
		}
		if e.IsValue() && e.Value != nil {
			leaves[*e.Value] = struct{}{}
		}
	}
}
