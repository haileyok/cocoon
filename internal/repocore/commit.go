package repocore

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
	"github.com/jcalabro/atmos/repo"
)

// SignCommit makes the version 3 commit of the tree at data.
func SignCommit(did, rev string, data cbor.CID, key crypto.PrivateKey) (cbor.CID, []byte, error) {
	commit := &repo.Commit{DID: did, Version: Version, Data: data, Rev: rev}
	if err := commit.Sign(key); err != nil {
		return cbor.CID{}, nil, fmt.Errorf("signing commit: %w", err)
	}
	c, b, err := EncodeCommit(commit)
	if err != nil {
		return cbor.CID{}, nil, fmt.Errorf("marshaling commit: %w", err)
	}
	return c, b, nil
}

// CommitTree writes the tree's changed nodes to store, then signs and
// stores a version 3 commit of it. It returns the commit's CID and the
// tree's root (the commit's data).
func CommitTree(store mst.BlockStore, tree *mst.Tree, did, rev string, key crypto.PrivateKey) (cbor.CID, cbor.CID, error) {
	data, err := tree.WriteBlocks(store)
	if err != nil {
		return cbor.CID{}, cbor.CID{}, fmt.Errorf("writing MST blocks: %w", err)
	}
	c, b, err := SignCommit(did, rev, data, key)
	if err != nil {
		return cbor.CID{}, cbor.CID{}, err
	}
	if err := store.PutBlock(c, b); err != nil {
		return cbor.CID{}, cbor.CID{}, fmt.Errorf("writing commit block: %w", err)
	}
	return c, data, nil
}

// RemovedBlocks returns the blocks a commit supersedes, to delete from
// storage once it is persisted:
//
//   - MST node blocks reachable before and not now;
//   - record blocks linked before and not now (updates and deletes);
//   - the previous commit block;
//   - blocks this commit wrote that ended up unlinked, eg a record created
//     and then deleted in the same batch.
//
// bs is the store the commit was written through, tree its tree after the
// ops. refs, when not nil, must count the leaves of that tree (the caller
// keeps it current with LeafRefs.Apply); it answers "is this CID still a
// record of the repo" without walking the tree. With refs nil the whole
// tree is walked on the first CID the touched keys do not account for.
// The new commit block is always kept. This mirrors the reference PDS
// DataDiff removedCids, including its cancel-out for same-batch churn.
func RemovedBlocks(bs *recording_blockstore.RecordingBlockstore, tree *mst.Tree, refs LeafRefs, prevData, newData, prevCommit, newCommit cbor.CID, ops []*Op) ([]cbor.CID, error) {
	diff, err := DiffTrees(bs, prevData, newData, bs.Wrote)
	if err != nil {
		return nil, err
	}

	// A record CID is linked if any key in the new tree holds it. The keys
	// this commit touched answer most lookups; the whole tree is walked only
	// for a CID they do not hold.
	near := map[cbor.CID]bool{}
	for _, op := range ops {
		v, err := tree.Get(op.Path)
		if err != nil {
			return nil, err
		}
		if v != nil {
			near[*v] = true
		}
	}
	var all map[cbor.CID]bool
	linked := func(c cbor.CID) (bool, error) {
		if c == newCommit || diff.NewNodes[c] || near[c] {
			return true, nil
		}
		if refs != nil {
			return refs[c] > 0, nil
		}
		if all == nil {
			all = map[cbor.CID]bool{}
			if err := tree.Walk(func(_ string, v cbor.CID) error {
				all[v] = true
				return nil
			}); err != nil {
				return false, err
			}
		}
		return all[c], nil
	}
	return removedBlocks(bs, diff.RemovedNodes, diff.RemovedLeaves, prevCommit, linked)
}

// Superseded is RemovedBlocks for a tree of which only a part may have been read.
// links counts what links a block in the new commit. It must hold every record
// that ops replaced or that the batch wrote, if one of the new tree's keys holds
// it: without a count such a block counts as superseded.
func Superseded(bs *recording_blockstore.RecordingBlockstore, diff *Diff, links LeafRefs, prevCommit, newCommit cbor.CID, ops []*Op) ([]cbor.CID, error) {
	var replaced []cbor.CID
	for _, op := range ops {
		if op.Prev != nil {
			replaced = append(replaced, *op.Prev)
		}
	}
	return removedBlocks(bs, diff.RemovedNodes, replaced, prevCommit, func(c cbor.CID) (bool, error) {
		return c == newCommit || diff.NewNodes[c] || links[c] > 0, nil
	})
}

// removedBlocks returns those of nodes, leaves, prevCommit and what bs wrote that
// are no longer linked.
func removedBlocks(bs *recording_blockstore.RecordingBlockstore, nodes, leaves []cbor.CID, prevCommit cbor.CID, linked func(cbor.CID) (bool, error)) ([]cbor.CID, error) {
	removed := map[cbor.CID]bool{}
	var out []cbor.CID
	consider := func(c cbor.CID) error {
		if removed[c] {
			return nil
		}
		ok, err := linked(c)
		if err != nil {
			return err
		}
		if !ok {
			removed[c] = true
			out = append(out, c)
		}
		return nil
	}
	for _, c := range nodes {
		if err := consider(c); err != nil {
			return nil, err
		}
	}
	for _, c := range leaves {
		if err := consider(c); err != nil {
			return nil, err
		}
	}
	if err := consider(prevCommit); err != nil {
		return nil, err
	}
	for _, b := range bs.GetWriteLog() {
		if err := consider(b.CID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// LeafRefs counts, for each record CID, how many keys of a tree hold it.
// It lets RemovedBlocks decide whether a superseded record block is still
// linked from elsewhere in the repo without walking the whole tree, which
// on every write cost time proportional to the repo's size.
type LeafRefs map[cbor.CID]int32

// BuildLeafRefs counts the leaves of tree.
func BuildLeafRefs(tree *mst.Tree) (LeafRefs, error) {
	refs := LeafRefs{}
	if err := tree.Walk(func(_ string, v cbor.CID) error {
		refs[v]++
		return nil
	}); err != nil {
		return nil, err
	}
	return refs, nil
}

// Apply updates refs for ops, in the order ApplyOp produced them against
// the tree refs counted. Each op's Prev left its key and its Value took it.
func (refs LeafRefs) Apply(ops []*Op) {
	for _, op := range ops {
		if op.Prev != nil {
			if n := refs[*op.Prev] - 1; n > 0 {
				refs[*op.Prev] = n
			} else {
				delete(refs, *op.Prev)
			}
		}
		if op.Value != nil {
			refs[*op.Value]++
		}
	}
}

// CommitCAR is the firehose #commit's blocks, in the reference PDS's order:
// the tree nodes the commit wrote, the record each create or update wrote, the
// commit, and then the other nodes on the path to each key an op wrote in the
// new tree and to its neighbours, a covering proof for every write. A consumer
// inverts the commit with them, and every commit carries the tree's root, even
// one that changed no node or has no ops; indigo wrote them because it marked
// them dirty, atmos writes only nodes whose content changed.
//
// It leaves out what the commit wrote and also superseded (removed, from
// RemovedBlocks: eg a record version a later op in the batch replaced) and,
// like the reference PDS, the records that deletes removed.
func CommitCAR(bs *recording_blockstore.RecordingBlockstore, newCommit, newData cbor.CID, ops []*Op, removed []cbor.CID) ([]byte, error) {
	hb, err := carutil.Header(newCommit)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Write(hb)
	written := map[cbor.CID]bool{}
	write := func(c cbor.CID, data []byte) error {
		written[c] = true
		return carutil.WriteBlock(&out, c.Bytes(), data)
	}
	put := func(c cbor.CID) error {
		if written[c] {
			return nil
		}
		data, err := bs.GetBlock(c)
		if err != nil {
			return err
		}
		return write(c, data)
	}
	notNode := make(map[cbor.CID]bool, len(removed)+len(ops)+1)
	for _, c := range removed {
		notNode[c] = true
	}
	records := make([]cbor.CID, 0, len(ops)+1)
	for _, op := range ops {
		if op.IsCreate() || op.IsUpdate() {
			records = append(records, *op.Value)
			notNode[*op.Value] = true
		}
	}
	notNode[newCommit] = true
	// A tree is written from the bottom up, and sent from the top down.
	for _, b := range slices.Backward(bs.GetWriteLog()) {
		if written[b.CID] || notNode[b.CID] {
			continue
		}
		if err := write(b.CID, b.Data); err != nil {
			return nil, err
		}
	}
	for _, c := range append(records, newCommit) {
		if err := put(c); err != nil {
			return nil, err
		}
	}
	// The tree's root, even when no op names a key (an empty batch): a
	// consumer cannot load the tree without it.
	if err := put(newData); err != nil {
		return nil, err
	}
	for _, op := range ops {
		nodes, err := coveringNodes(bs, newData, op.Path)
		if err != nil {
			return nil, err
		}
		for _, c := range nodes {
			if err := put(c); err != nil {
				return nil, err
			}
		}
	}
	return out.Bytes(), nil
}

// ErrRecordNotFound is returned by ProofBlocks for a key the tree does not
// hold.
var ErrRecordNotFound = fmt.Errorf("record not found")

// ProofBlocks returns the blocks proving key under the commit at
// commitCid: the commit, the MST nodes on the key's path and the record.
func ProofBlocks(store mst.BlockStore, commitCid cbor.CID, key string) ([]carutil.Block, error) {
	proof, found, err := RecordProof(store, commitCid, key)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%w: %s", ErrRecordNotFound, key)
	}
	return proof, nil
}

// RecordProof returns the blocks proving key's presence or absence under
// the commit at commitCid, and whether the key is present. Either way the
// proof is the commit and the MST nodes a search for key visits; a present
// key adds its record. Those nodes are enough to show an absent key is
// absent: every node a lookup would read is there, and none holds it. This
// is the reference implementation's MST.cidsForPath, which its
// sync.getRecord serves for a missing record as well as a present one.
func RecordProof(store mst.BlockStore, commitCid cbor.CID, key string) ([]carutil.Block, bool, error) {
	commitData, err := store.GetBlock(commitCid)
	if err != nil {
		return nil, false, fmt.Errorf("reading commit block for proof: %w", err)
	}
	commit, err := DecodeCommit(commitData)
	if err != nil {
		return nil, false, fmt.Errorf("parsing commit block: %w", err)
	}
	if !validKeyLength(key) {
		return nil, false, ErrInvalidKey
	}
	nodes, recordCid, err := PathNodes(store, commit.Data, key)
	if err != nil {
		return nil, false, err
	}
	proof := []carutil.Block{{CID: commitCid, Data: commitData}}
	for _, nc := range nodes {
		b, err := store.GetBlock(nc)
		if err != nil {
			return nil, false, fmt.Errorf("reading MST node for proof: %w", err)
		}
		proof = append(proof, carutil.Block{CID: nc, Data: b})
	}
	if recordCid == nil {
		return proof, false, nil
	}
	b, err := store.GetBlock(*recordCid)
	if err != nil {
		return nil, false, fmt.Errorf("reading record block for proof: %w", err)
	}
	return append(proof, carutil.Block{CID: *recordCid, Data: b}), true, nil
}

// Reachable returns every block reachable from the commit at head: the
// commit, its MST nodes and its record blocks.
func Reachable(store mst.BlockStore, head cbor.CID) (map[cbor.CID]bool, error) {
	commit, err := ReadCommit(store, head)
	if err != nil {
		return nil, err
	}
	live := map[cbor.CID]bool{head: true}
	add := func(c cbor.CID) { live[c] = true }
	if err := WalkNodes(store, commit.Data, add, func(_ string, c cbor.CID) { add(c) }); err != nil {
		return nil, err
	}
	return live, nil
}
