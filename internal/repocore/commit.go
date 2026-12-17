package repocore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
	"github.com/jcalabro/atmos/repo"
)

// CommitTree writes the tree's changed nodes to store, then signs and
// stores a version 3 commit of it. It returns the commit's CID and the
// tree's root (the commit's data).
func CommitTree(store mst.BlockStore, tree *mst.Tree, did, rev string, key crypto.PrivateKey) (cbor.CID, cbor.CID, error) {
	data, err := tree.WriteBlocks(store)
	if err != nil {
		return cbor.CID{}, cbor.CID{}, fmt.Errorf("writing MST blocks: %w", err)
	}
	commit := &repo.Commit{DID: did, Version: Version, Data: data, Rev: rev}
	if err := commit.Sign(key); err != nil {
		return cbor.CID{}, cbor.CID{}, fmt.Errorf("signing commit: %w", err)
	}
	c, b, err := EncodeCommit(commit)
	if err != nil {
		return cbor.CID{}, cbor.CID{}, fmt.Errorf("marshaling commit: %w", err)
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
	for _, c := range diff.RemovedNodes {
		if err := consider(c); err != nil {
			return nil, err
		}
	}
	for _, c := range diff.RemovedLeaves {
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

// Import is a repository CAR checked for import.
type Import struct {
	Root    cbor.CID
	Commit  *repo.Commit
	Store   *mst.MemBlockStore
	Tree    *mst.Tree
	Blocks  []carutil.Block
	Records []ImportRecord
}

// ImportRecord is one record of an imported repository, in key order.
type ImportRecord struct {
	NSID, RKey string
	CID        cbor.CID
	Data       []byte
}

// ErrRootCount means that a CAR names no root, or several.
var ErrRootCount = errors.New("expected one root")

// ReadImport checks a repository CAR for import into did's account, using
// the CAR alone: well-framed sections, one root, a version 3 commit for
// did, a complete and canonical tree, and record keys and records cocoon
// can store.
func ReadImport(ctx context.Context, body []byte, did string) (*Import, error) {
	// Frame-check every section up front, so a truncated or empty section is
	// an error and never mistaken for a clean end of the CAR.
	for remaining := body; len(remaining) > 0; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		size, n := binary.Uvarint(remaining)
		if n <= 0 || size == 0 || size > uint64(len(remaining)-n) {
			return nil, fmt.Errorf("invalid CAR section length")
		}
		remaining = remaining[n+int(size):]
	}
	if rootless, _ := carutil.Header(); bytes.HasPrefix(body, rootless) { // which atmos doesn't read
		return nil, ErrRootCount
	}
	cs, err := carutil.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if len(cs.Roots) != 1 {
		return nil, ErrRootCount
	}
	im := &Import{Root: cs.Roots[0], Store: mst.NewMemBlockStore()}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		block, err := cs.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if err := im.Store.PutBlock(block.CID, block.Data); err != nil {
			return nil, err
		}
		im.Blocks = append(im.Blocks, block)
	}
	im.Commit, err = ReadCommit(im.Store, im.Root)
	if err != nil {
		return nil, err
	}
	if err := VerifyStructure(im.Commit); err != nil {
		return nil, err
	}
	if im.Commit.DID != did {
		return nil, fmt.Errorf("commit DID does not match account")
	}
	// Loading every node rejects a missing node (an incomplete tree) and a
	// non-canonical one.
	im.Tree = mst.LoadTree(im.Store, im.Commit.Data)
	if err := im.Tree.LoadAll(); err != nil {
		return nil, fmt.Errorf("loading MST: %w", err)
	}
	var previous string
	err = im.Tree.Walk(func(key string, c cbor.CID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if key <= previous {
			return fmt.Errorf("repository keys are not strictly ordered")
		}
		previous = key
		nsid, rkey, ok := strings.Cut(key, "/")
		if !ok {
			return fmt.Errorf("invalid record path")
		}
		if _, err := atmos.ParseNSID(nsid); err != nil {
			return err
		}
		if _, err := atmos.ParseRecordKey(rkey); err != nil {
			return err
		}
		block, err := im.Store.GetBlock(c)
		if err != nil {
			return err
		}
		if _, err := lexdata.DecodeStoredRecord(block); err != nil {
			return err
		}
		im.Records = append(im.Records, ImportRecord{NSID: nsid, RKey: rkey, CID: c, Data: block})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return im, nil
}
