package repocore

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"iter"
	"math/bits"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/yield"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	"github.com/jcalabro/atmos/repo"
)

// Import is a repository CAR checked for import. It holds the CAR's bytes and
// where each block is in them, and nothing else for each block, node or
// record: decoded, what fits into a CAR takes many times its size.
type Import struct {
	Commit *repo.Commit
	root   cbor.CID
	blocks *carBlocks
}

// ErrRootCount means that a CAR names no root, or several.
var ErrRootCount = errors.New("expected one root")

// ReadImport checks a repository CAR for import into did's account, using
// the CAR alone: well-framed sections, one root, a version 3 commit for
// did, a complete and canonical tree, and record keys and records cocoon
// can store. The result uses body, which must not change.
func ReadImport(ctx context.Context, body []byte, did string) (*Import, error) {
	// Frame-check every section up front, so a truncated or empty section is
	// an error and never mistaken for a clean end of the CAR.
	sections, header := 0, 0
	for remaining := body; len(remaining) > 0; sections++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		size, n := binary.Uvarint(remaining)
		if n <= 0 || size == 0 || size > uint64(len(remaining)-n) {
			return nil, fmt.Errorf("invalid CAR section length")
		}
		if sections == 0 {
			header = n + int(size)
		}
		remaining = remaining[n+int(size):]
	}
	if rootless, _ := carutil.Header(); bytes.HasPrefix(body, rootless) { // which atmos doesn't read
		return nil, ErrRootCount
	}
	cs, err := carutil.NewReader(bytes.NewReader(body[:header]))
	if err != nil {
		return nil, err
	}
	if len(cs.Roots) != 1 {
		return nil, ErrRootCount
	}
	im := &Import{root: cs.Roots[0]}
	work := yield.Begin()
	defer work.End()
	if im.blocks, err = readCARBlocks(ctx, body, header, sections, &work); err != nil {
		return nil, err
	}
	im.Commit, err = ReadCommit(im.blocks, im.root)
	if err != nil {
		return nil, err
	}
	if err := VerifyStructure(im.Commit); err != nil {
		return nil, err
	}
	if im.Commit.DID != did {
		return nil, fmt.Errorf("commit DID does not match account")
	}
	// This rejects a missing node (an incomplete tree), a non-canonical one and
	// a missing record.
	err = im.Leaves(func(key string, c cbor.CID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		work.Often()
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
		data, err := im.blocks.GetBlock(c)
		if err != nil {
			return err
		}
		_, err = lexdata.DecodeStoredRecord(data)
		return err
	})
	if err != nil {
		return nil, err
	}
	return im, nil
}

// Leaves calls fn for each record's key and CID, in key order.
func (im *Import) Leaves(fn func(key string, c cbor.CID) error) error {
	return walkTree(im.blocks, im.Commit.Data, fn)
}

// GetBlock returns a block of the CAR.
func (im *Import) GetBlock(c cbor.CID) ([]byte, error) { return im.blocks.GetBlock(c) }

// Blocks returns the blocks of the tree and its records, each once and in the
// order of their hashes, which is that of the database's index. The commit is not
// among them, as a new one takes its place, nor are blocks that the tree doesn't
// reach: no later write would remove those.
func (im *Import) Blocks() iter.Seq[carutil.Block] {
	return func(yield func(carutil.Block) bool) {
		type place struct {
			hash uint64 // its first bytes
			slot int
		}
		n := 0
		for _, at := range im.blocks.slots {
			n += int(at >> 31) // blockRead
		}
		order := make([]place, 0, n)
		for slot, at := range im.blocks.slots {
			if at&blockRead == 0 {
				continue
			}
			if c := im.blocks.at(slot).CID; c != im.root {
				hash := c.Hash()
				order = append(order, place{binary.BigEndian.Uint64(hash[:]), slot})
			}
		}
		slices.SortFunc(order, func(a, b place) int { return cmp.Compare(a.hash, b.hash) })
		for _, p := range order {
			if !yield(im.blocks.at(p.slot)) {
				return
			}
		}
	}
}

// Has tells whether c is one of Blocks.
func (im *Import) Has(c cbor.CID) bool {
	slot, ok := im.blocks.find(c)
	return ok && im.blocks.slots[slot]&blockRead != 0 && c != im.root
}

// carBlocks finds the blocks of a CAR in its bytes. It is a hash table with
// open addressing: a map from CID takes about 70 bytes for a block, and a CAR
// may have one for every 42.
type carBlocks struct {
	body   []byte
	header int // its size
	seed   maphash.Seed
	// slots hold the offset of a block's section, and blockRead once the block
	// was read. No block is at 0.
	slots []uint32
}

// blockRead marks a block that was read. ReadImport reads each that the tree
// reaches.
const blockRead = 1 << 31

func readCARBlocks(ctx context.Context, body []byte, header, sections int, work *yield.Work) (*carBlocks, error) {
	if uint64(len(body)) >= blockRead { // an int may have 32 bits
		return nil, fmt.Errorf("a CAR of %d bytes is too large", len(body))
	}
	b := &carBlocks{body: body, header: header, seed: maphash.MakeSeed(),
		slots: make([]uint32, 1<<bits.Len(uint(sections)*3/2))} // some stay free, as find needs
	for at := header; at < len(body); {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		work.Often()
		block, size, err := carutil.ParseBlock(body[at:])
		if err != nil {
			return nil, err
		}
		if actual := cbor.ComputeCID(block.CID.Codec(), block.Data); actual != block.CID {
			return nil, fmt.Errorf("block %s has the hash of %s", block.CID, actual)
		}
		if slot, ok := b.find(block.CID); !ok {
			b.slots[slot] = uint32(at)
		}
		at += size
	}
	return b, nil
}

// find returns c's slot, or the free one for it.
func (b *carBlocks) find(c cbor.CID) (slot int, ok bool) {
	for slot = int(maphash.Comparable(b.seed, c)) & (len(b.slots) - 1); b.slots[slot] != 0; slot = (slot + 1) & (len(b.slots) - 1) {
		if b.at(slot).CID == c {
			return slot, true
		}
	}
	return slot, false
}

func (b *carBlocks) at(slot int) carutil.Block {
	block, _, _ := carutil.ParseBlock(b.body[b.slots[slot]&^blockRead:]) // it was read before
	return block
}

func (b *carBlocks) GetBlock(c cbor.CID) ([]byte, error) {
	slot, ok := b.find(c)
	if !ok {
		return nil, fmt.Errorf("%w: %s", mst.ErrBlockNotFound, c)
	}
	b.slots[slot] |= blockRead
	return b.at(slot).Data, nil
}

func (b *carBlocks) PutBlock(cbor.CID, []byte) error {
	return errors.New("the blocks of a CAR are read-only")
}

// walkTree calls fn for each leaf of the tree at root, in key order. It refuses
// every tree that mst.Tree's LoadAll refuses, but that holds all nodes with
// their keys, which can be several times as large as the blocks: a node has
// only what differs from the key before.
func walkTree(store mst.BlockStore, root cbor.CID, fn func(key string, val cbor.CID) error) error {
	w := &treeWalk{store: store, fn: fn}
	return w.visit(root, -1, 0)
}

type treeWalk struct {
	store mst.BlockStore
	fn    func(key string, val cbor.CID) error
	prev  string // the last key visited; valid ones aren't empty
}

// visit walks the node c and what is below it. height is the layer that its
// parent puts it on, or -1 for the root, whose keys decide.
func (w *treeWalk) visit(c cbor.CID, height, depth int) error {
	if depth > mst.MaxDepth {
		return mst.ErrMaxDepthExceeded
	}
	data, err := w.store.GetBlock(c)
	if err != nil {
		return fmt.Errorf("loading node %s: %w", c, err)
	}
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: node %s: %w", mst.ErrInvalidTree, c, fmt.Errorf(format, args...))
	}
	nd, err := mst.DecodeNodeData(data)
	if err != nil {
		return invalid("%w", err)
	}
	isRoot := height < 0
	if len(nd.Entries) == 0 && !isRoot && !nd.Left.HasVal() {
		return invalid("empty node below the root")
	}
	height = max(height, 0)
	parent := nd.Left.HasVal()
	var key []byte
	for i, e := range nd.Entries {
		if e.PrefixLen > len(key) {
			return invalid("entry %d: a prefix of %d bytes after a key of %d", i, e.PrefixLen, len(key))
		}
		if e.PrefixLen < len(key) && len(e.KeySuffix) > 0 && e.KeySuffix[0] == key[e.PrefixLen] {
			return invalid("entry %d: its prefix of %d bytes is shorter than what it shares with the previous key", i, e.PrefixLen)
		}
		key = append(key[:e.PrefixLen], e.KeySuffix...)
		k := string(key)
		if !mst.IsValidMstKey(k) {
			return invalid("entry %d: invalid key %q", i, k)
		}
		h := int(mst.HeightForKey(k))
		if i == 0 && isRoot {
			height = h
		}
		if h != height {
			return invalid("entry %d: key %q has height %d in a node at height %d", i, k, h, height)
		}
		parent = parent || e.Right.HasVal()
	}
	if parent && height == 0 {
		return invalid("node at height 0 has a child")
	}

	if nd.Left.HasVal() {
		if err := w.visit(nd.Left.Val(), height-1, depth+1); err != nil {
			return err
		}
	}
	key = key[:0]
	for _, e := range nd.Entries {
		key = append(key[:e.PrefixLen], e.KeySuffix...)
		k := string(key)
		if k <= w.prev {
			return fmt.Errorf("%w: key %q is not greater than previous key %q", mst.ErrInvalidTree, k, w.prev)
		}
		w.prev = k
		if err := w.fn(k, e.Value); err != nil {
			return err
		}
		if e.Right.HasVal() {
			if err := w.visit(e.Right.Val(), height-1, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}
