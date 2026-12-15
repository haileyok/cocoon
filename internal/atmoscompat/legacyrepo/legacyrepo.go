// Package legacyrepo is cocoon's repository code before Step 5 of the atmos
// migration, on indigo atproto/repo and the go-ipfs block packages. It is
// kept, trimmed to what the write path computed, as the baseline for
// differential tests: commits, op rules, removedCids, the firehose CAR
// blocks, record proofs, import checks and the GC live set.
//
// The function bodies are copied from server/repo.go, server/repo_gc.go,
// server/handle_import_repo.go and recording_blockstore at commit bda5d14.
// Do not change them to match new behaviour; that defeats the comparison.
package legacyrepo

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	atp "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/ipfscompat"
	"github.com/haileyok/cocoon/internal/lexdata"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	"github.com/ipfs/go-datastore"
	dssync "github.com/ipfs/go-datastore/sync"
	blockstore "github.com/ipfs/go-ipfs-blockstore"
	ipld "github.com/ipfs/go-ipld-format"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/multiformats/go-multihash"
)

// NewStore returns an in-memory blockstore, standing in for the blocks table.
func NewStore() blockstore.Blockstore {
	return blockstore.NewBlockstore(dssync.MutexWrap(datastore.NewMapDatastore()))
}

// overlay is the read-only SqliteBlockstore applyWrites staged a batch in:
// puts stay in memory, reads fall through to the database.
type overlay struct {
	blockstore.Blockstore
	inserts map[cid.Cid]blocks.Block
}

func (o *overlay) Get(ctx context.Context, c cid.Cid) (blocks.Block, error) {
	if b, ok := o.inserts[c]; ok {
		return b, nil
	}
	return o.Blockstore.Get(ctx, c)
}

func (o *overlay) Put(_ context.Context, b blocks.Block) error {
	o.inserts[b.Cid()] = b
	return nil
}

// recording is the old recording_blockstore: Put goes to the base store and
// into the write log (a map, so unordered).
type recording struct {
	blockstore.Blockstore
	inserts map[cid.Cid]blocks.Block
}

func (bs *recording) Put(ctx context.Context, block blocks.Block) error {
	if err := bs.Blockstore.Put(ctx, block); err != nil {
		return err
	}
	bs.inserts[block.Cid()] = block
	return nil
}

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

// OpenRepo is the old openRepo.
func OpenRepo(ctx context.Context, bs atp.RepoBlockSource, rootCid cid.Cid, did string) (*atp.Repo, error) {
	commitBlock, err := bs.Get(ctx, rootCid)
	if err != nil {
		return nil, fmt.Errorf("reading commit block: %w", err)
	}
	var commit atp.Commit
	if err := commit.UnmarshalCBOR(bytes.NewReader(commitBlock.RawData())); err != nil {
		return nil, fmt.Errorf("parsing commit block: %w", err)
	}
	tree, err := mst.LoadTreeFromStore(ctx, bs, commit.Data)
	if err != nil {
		return nil, fmt.Errorf("loading MST: %w", err)
	}
	clk := syntax.ClockFromTID(syntax.TID(commit.Rev))
	return &atp.Repo{DID: syntax.DID(did), Clock: &clk, MST: *tree, RecordStore: bs}, nil
}

// CommitRepo is the old commitRepo. It returns the commit too, so a test
// can compare its unsigned bytes.
func CommitRepo(ctx context.Context, bs blockstore.Blockstore, r *atp.Repo, signingKey []byte) (cid.Cid, *atp.Commit, error) {
	if _, err := r.MST.WriteDiffBlocks(ctx, bs); err != nil {
		return cid.Undef, nil, fmt.Errorf("writing MST blocks: %w", err)
	}
	commit, err := r.Commit()
	if err != nil {
		return cid.Undef, nil, fmt.Errorf("creating commit: %w", err)
	}
	privkey, err := atcrypto.ParsePrivateK256(signingKey)
	if err != nil {
		return cid.Undef, nil, fmt.Errorf("parsing signing key: %w", err)
	}
	if err := signCommit(commit, privkey); err != nil {
		return cid.Undef, nil, fmt.Errorf("signing commit: %w", err)
	}
	buf := new(bytes.Buffer)
	if err := commit.MarshalCBOR(buf); err != nil {
		return cid.Undef, nil, fmt.Errorf("marshaling commit: %w", err)
	}
	commitCid, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(buf.Bytes())
	if err != nil {
		return cid.Undef, nil, fmt.Errorf("computing commit CID: %w", err)
	}
	blk, err := blocks.NewBlockWithCid(buf.Bytes(), commitCid)
	if err != nil {
		return cid.Undef, nil, fmt.Errorf("creating commit block: %w", err)
	}
	if err := bs.Put(ctx, blk); err != nil {
		return cid.Undef, nil, fmt.Errorf("writing commit block: %w", err)
	}
	return commitCid, commit, nil
}

// Genesis is the old initializeGenesisRepo, writing to bs.
func Genesis(ctx context.Context, bs blockstore.Blockstore, did string, signingKey []byte) (cid.Cid, *atp.Commit, error) {
	clk := syntax.NewTIDClock(0)
	r := &atp.Repo{DID: syntax.DID(did), Clock: clk, MST: mst.NewEmptyTree(), RecordStore: bs}
	return CommitRepo(ctx, bs, r, signingKey)
}

// CollectTreeBlocks is the old collectTreeBlocks.
func CollectTreeBlocks(n *mst.Node, nodes map[cid.Cid]struct{}, leaves map[cid.Cid]struct{}) {
	if n == nil {
		return
	}
	if n.CID != nil {
		nodes[*n.CID] = struct{}{}
	}
	for _, e := range n.Entries {
		if e.Child != nil {
			CollectTreeBlocks(e.Child, nodes, leaves)
		}
		if e.IsValue() && e.Value != nil {
			leaves[*e.Value] = struct{}{}
		}
	}
}

// ComputeRemovedCids is the old computeRemovedCids.
func ComputeRemovedCids(prev *mst.Node, curr *mst.Node, prevCommitCids []cid.Cid, newBlocks []cid.Cid, newRoot cid.Cid) []cid.Cid {
	prevNodes := map[cid.Cid]struct{}{}
	prevLeaves := map[cid.Cid]struct{}{}
	CollectTreeBlocks(prev, prevNodes, prevLeaves)
	currNodes := map[cid.Cid]struct{}{}
	currLeaves := map[cid.Cid]struct{}{}
	CollectTreeBlocks(curr, currNodes, currLeaves)
	linked := func(c cid.Cid) bool {
		if c == newRoot {
			return true
		}
		if _, ok := currNodes[c]; ok {
			return true
		}
		if _, ok := currLeaves[c]; ok {
			return true
		}
		return false
	}
	removed := map[cid.Cid]struct{}{}
	for c := range prevNodes {
		if !linked(c) {
			removed[c] = struct{}{}
		}
	}
	for c := range prevLeaves {
		if !linked(c) {
			removed[c] = struct{}{}
		}
	}
	for _, c := range prevCommitCids {
		if !linked(c) {
			removed[c] = struct{}{}
		}
	}
	for _, c := range newBlocks {
		if !linked(c) {
			removed[c] = struct{}{}
		}
	}
	out := make([]cid.Cid, 0, len(removed))
	for c := range removed {
		out = append(out, c)
	}
	return out
}

// Write is one record write in a batch: Record nil deletes Path.
type Write struct {
	Path   string
	Record []byte
}

// Result is what the old applyWrites computed for one batch.
type Result struct {
	Commit    cid.Cid
	Signed    *atp.Commit
	Ops       []*atp.Operation
	Removed   []cid.Cid
	CARBlocks map[cid.Cid][]byte // the firehose #commit CAR's blocks
	WriteLog  map[cid.Cid][]byte
}

// Apply is the old applyWrites from the cached repo r at rootcid: records
// are put, each write is an atp.ApplyOp, the tree is committed, and
// removedCids and the firehose CAR blocks are computed. Nothing is
// persisted; Persist does that. r is mutated, as the cached repo was.
func Apply(ctx context.Context, db blockstore.Blockstore, r *atp.Repo, rootcid cid.Cid, writes []Write, signingKey []byte) (*Result, error) {
	dbs := &overlay{Blockstore: db, inserts: map[cid.Cid]blocks.Block{}}
	bs := &recording{Blockstore: dbs, inserts: map[cid.Cid]blocks.Block{}}

	prevTree := r.MST.Copy()
	var ops []*atp.Operation
	for _, w := range writes {
		var val *cid.Cid
		if w.Record != nil {
			c, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(w.Record)
			if err != nil {
				return nil, err
			}
			blk, err := blocks.NewBlockWithCid(w.Record, c)
			if err != nil {
				return nil, err
			}
			if err := bs.Put(ctx, blk); err != nil {
				return nil, err
			}
			val = &c
		}
		op, err := atp.ApplyOp(&r.MST, w.Path, val)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	newroot, commit, err := CommitRepo(ctx, bs, r, signingKey)
	if err != nil {
		return nil, err
	}
	var newBlocks []cid.Cid
	for c := range bs.inserts {
		newBlocks = append(newBlocks, c)
	}
	res := &Result{
		Commit:    newroot,
		Signed:    commit,
		Ops:       ops,
		Removed:   ComputeRemovedCids(prevTree.Root, r.MST.Root, []cid.Cid{rootcid}, newBlocks, newroot),
		CARBlocks: map[cid.Cid][]byte{},
		WriteLog:  map[cid.Cid][]byte{},
	}
	for _, op := range ops {
		var c *cid.Cid
		if op.IsCreate() || op.IsUpdate() {
			c = op.Value
		} else if op.IsDelete() {
			c = op.Prev
		}
		if c == nil {
			continue
		}
		blk, err := dbs.Get(ctx, *c)
		if err != nil {
			return nil, err
		}
		res.CARBlocks[blk.Cid()] = blk.RawData()
	}
	for c, blk := range bs.inserts {
		res.CARBlocks[c] = blk.RawData()
		res.WriteLog[c] = blk.RawData()
	}
	return res, nil
}

// Persist writes a batch's blocks to db and deletes its removed blocks.
func Persist(ctx context.Context, db blockstore.Blockstore, res *Result) error {
	for c, b := range res.WriteLog {
		blk, err := blocks.NewBlockWithCid(b, c)
		if err != nil {
			return err
		}
		if err := db.Put(ctx, blk); err != nil {
			return err
		}
	}
	for _, c := range res.Removed {
		if err := db.DeleteBlock(ctx, c); err != nil && !ipld.IsNotFound(err) {
			return err
		}
	}
	return nil
}

// collectPathNodeCIDs is the old collectPathNodeCIDs.
func collectPathNodeCIDs(n *mst.Node, key []byte) []cid.Cid {
	if n == nil {
		return nil
	}
	var cids []cid.Cid
	if n.CID != nil {
		cids = append(cids, *n.CID)
	}
	height := mst.HeightForKey(key)
	if height >= n.Height {
		return cids
	}
	childIdx := -1
	for i, e := range n.Entries {
		if e.IsChild() {
			childIdx = i
			continue
		}
		if e.IsValue() {
			if bytes.Compare(key, e.Key) <= 0 {
				break
			}
			childIdx = -1
		}
	}
	if childIdx >= 0 && n.Entries[childIdx].Child != nil {
		cids = append(cids, collectPathNodeCIDs(n.Entries[childIdx].Child, key)...)
	}
	return cids
}

// RecordProof is the old getRecordProof over the repo r opened at
// commitCid: the commit, the MST nodes on the path and the record.
func RecordProof(ctx context.Context, dbs blockstore.Blockstore, r *atp.Repo, commitCid cid.Cid, path string) ([]blocks.Block, error) {
	var proofBlocks []blocks.Block
	nodeCIDs := collectPathNodeCIDs(r.MST.Root, []byte(path))
	rc, err := r.MST.Get([]byte(path))
	if err != nil {
		return nil, err
	}
	if rc == nil {
		return nil, fmt.Errorf("record not found: %s", path)
	}
	commitBlk, err := dbs.Get(ctx, commitCid)
	if err != nil {
		return nil, fmt.Errorf("reading commit block for proof: %w", err)
	}
	proofBlocks = append(proofBlocks, commitBlk)
	for _, nc := range nodeCIDs {
		blk, err := dbs.Get(ctx, nc)
		if err != nil {
			return nil, fmt.Errorf("reading MST node for proof: %w", err)
		}
		proofBlocks = append(proofBlocks, blk)
	}
	recordBlk, err := dbs.Get(ctx, *rc)
	if err != nil {
		return nil, fmt.Errorf("reading record block for proof: %w", err)
	}
	return append(proofBlocks, recordBlk), nil
}

// Live is the old repo GC live set: the head commit, every MST node and
// every record block reachable from it.
func Live(ctx context.Context, db blockstore.Blockstore, head cid.Cid, did string) (map[cid.Cid]struct{}, error) {
	live := map[cid.Cid]struct{}{head: {}}
	r, err := OpenRepo(ctx, db, head, did)
	if err != nil {
		return nil, fmt.Errorf("open repo at head: %w", err)
	}
	CollectTreeBlocks(r.MST.Root, live, live)
	return live, nil
}

// ImportRecord is one record the old import accepted.
type ImportRecord struct {
	Path string
	CID  cid.Cid
	Data []byte
}

// ReadImport is the old readRepoImport, returning the commit and the
// records instead of database rows.
func ReadImport(ctx context.Context, body []byte, did string) (*atp.Commit, []ImportRecord, error) {
	for remaining := body; len(remaining) > 0; {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		size, n := binary.Uvarint(remaining)
		if n <= 0 || size == 0 || size > uint64(len(remaining)-n) {
			return nil, nil, fmt.Errorf("invalid CAR section length")
		}
		remaining = remaining[n+int(size):]
	}
	cs, err := carutil.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	if len(cs.Roots) != 1 {
		return nil, nil, fmt.Errorf("expected one CAR root")
	}
	bs := atp.NewTinyBlockstore()
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		block, err := cs.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		blk, err := blocks.NewBlockWithCid(block.Data, ipfscompat.ToIPFS(block.CID))
		if err != nil {
			return nil, nil, err
		}
		if err := bs.Put(ctx, blk); err != nil {
			return nil, nil, err
		}
	}
	rootCid := ipfscompat.ToIPFS(cs.Roots[0])
	root, err := bs.Get(ctx, rootCid)
	if err != nil {
		return nil, nil, err
	}
	var commit atp.Commit
	if err := commit.UnmarshalCBOR(bytes.NewReader(root.RawData())); err != nil {
		return nil, nil, err
	}
	if err := commit.VerifyStructure(); err != nil {
		return nil, nil, err
	}
	if commit.DID != did {
		return nil, nil, fmt.Errorf("commit DID does not match account")
	}
	r, err := OpenRepo(ctx, bs, rootCid, did)
	if err != nil {
		return nil, nil, err
	}
	if r.MST.IsPartial() {
		return nil, nil, fmt.Errorf("incomplete repository tree")
	}
	if err := r.MST.Verify(); err != nil {
		return nil, nil, err
	}
	var records []ImportRecord
	var previous string
	err = r.MST.Walk(func(key []byte, c cid.Cid) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if string(key) <= previous {
			return fmt.Errorf("repository keys are not strictly ordered")
		}
		previous = string(key)
		nsid, rkey, ok := strings.Cut(string(key), "/")
		if !ok {
			return fmt.Errorf("invalid record path")
		}
		if _, err := atmos.ParseNSID(nsid); err != nil {
			return err
		}
		if _, err := atmos.ParseRecordKey(rkey); err != nil {
			return err
		}
		block, err := bs.Get(ctx, c)
		if err != nil {
			return err
		}
		if _, err := lexdata.DecodeStoredRecord(block.RawData()); err != nil {
			return err
		}
		records = append(records, ImportRecord{Path: string(key), CID: c, Data: block.RawData()})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return &commit, records, nil
}
