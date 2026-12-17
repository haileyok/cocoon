// Package repocore is cocoon's repository layer on atmos: commits, record
// operations and walks over stored MST nodes.
//
// atmos's mst.Tree keeps its nodes unexported and has no operation type, so
// the pieces cocoon needs and indigo used to provide live here:
//
//   - Op and ApplyOp, with indigo's operation rules;
//   - VerifyStructure, indigo's commit structure check;
//   - walks over node blocks for proofs, garbage collection and the blocks a
//     commit supersedes;
//   - the commit pipeline (CommitTree, RemovedBlocks, CommitCAR), record
//     proofs (ProofBlocks), the GC live set (Reachable) and import checks
//     (ReadImport), kept apart from the server so the differential tests in
//     compat/atmoscompat can run them against the pre-atmos code.
package repocore

import (
	"errors"
	"fmt"
	"slices"

	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	"github.com/jcalabro/atmos/repo"
	"github.com/jcalabro/gt"
)

// Version is the repo commit version cocoon writes and accepts.
const Version = 3

// maxDepth bounds walks over stored nodes. A canonical MST is far shallower;
// this only stops a cyclic or adversarial node chain.
const maxDepth = 256

// ErrInvalidKey is indigo's error for an empty or over-long key.
var ErrInvalidKey = errors.New("bytestring not a valid MST key")

// maxKeyBytes is indigo's MAX_KEY_BYTES.
const maxKeyBytes = 1024

// validKeyLength is indigo's mst.IsValidKey. atmos's Insert additionally
// checks the key's characters; Get and Remove check nothing.
func validKeyLength(key string) bool {
	return len(key) > 0 && len(key) <= maxKeyBytes
}

// Op is one change to the tree, as indigo's repo.Operation: Value is the new
// record CID (nil for a delete) and Prev the old one (nil if absent).
type Op struct {
	Path  string
	Value *cbor.CID
	Prev  *cbor.CID
}

func (op *Op) IsCreate() bool { return op.Value != nil && op.Prev == nil }

func (op *Op) IsUpdate() bool {
	return op.Value != nil && op.Prev != nil && *op.Value != *op.Prev
}

func (op *Op) IsDelete() bool { return op.Value == nil && op.Prev != nil }

// NetOps reduces ops, in the order ApplyOp produced them, to one op per
// path: the value before the first op on the path and the value after the
// last, in order of first appearance. A #commit may list a path only once
// (atmos's and indigo's verifiers reject a repeated path), and its prev
// must be the value in the previous commit. A path whose value did not
// change keeps an op that is none of create, update or delete: it is not
// listed (indigo's verifier rejects an update whose cid is its prev), but
// the commit still carries its proof.
func NetOps(ops []*Op) []*Op {
	at := make(map[string]int, len(ops))
	out := make([]*Op, 0, len(ops))
	for _, op := range ops {
		if i, ok := at[op.Path]; ok {
			out[i].Value = op.Value
			continue
		}
		at[op.Path] = len(out)
		n := *op
		out = append(out, &n)
	}
	return out
}

// ApplyOp is indigo's repo.ApplyOp on an atmos tree: it inserts val at path,
// or removes path when val is nil, and returns the operation with the value
// it replaced. Writing the value already present, or removing an absent key,
// returns an operation that is none of create, update or delete.
func ApplyOp(t *mst.Tree, path string, val *cbor.CID) (*Op, error) {
	if !validKeyLength(path) {
		return nil, ErrInvalidKey
	}
	got, err := t.Get(path)
	if err != nil {
		return nil, err
	}
	var prev *cbor.CID
	if got != nil {
		p := *got // Get points into the node, which the change below rewrites.
		prev = &p
	}
	op := &Op{Path: path, Prev: prev}
	if val != nil {
		v := *val
		op.Value = &v
		if prev != nil && *prev == v {
			return op, nil
		}
		if err := t.Insert(path, v); err != nil {
			return nil, err
		}
		return op, nil
	}
	if prev != nil {
		if err := t.Remove(path); err != nil {
			return nil, err
		}
	}
	return op, nil
}

// DecodeCommit decodes a stored commit block.
func DecodeCommit(b []byte) (*repo.Commit, error) {
	return repo.DecodeCommitCBOR(b)
}

// VerifyStructure is indigo's Commit.VerifyStructure: version 3, a
// signature, a valid DID and a valid TID rev. atmos's decoder also accepts
// version 2 commits and checks neither the DID nor the rev.
func VerifyStructure(c *repo.Commit) error {
	if c.Version != Version {
		return fmt.Errorf("unsupported repo version: %d", c.Version)
	}
	if len(c.Sig) == 0 {
		return fmt.Errorf("empty commit signature")
	}
	if _, err := atmos.ParseDID(c.DID); err != nil {
		return fmt.Errorf("invalid commit data: %w", err)
	}
	if _, err := atmos.ParseTID(c.Rev); err != nil {
		return fmt.Errorf("invalid commit data: %w", err)
	}
	return nil
}

// EncodeCommit returns a commit's block and CID.
func EncodeCommit(c *repo.Commit) (cbor.CID, []byte, error) {
	b, err := c.EncodeCBOR()
	if err != nil {
		return cbor.CID{}, nil, err
	}
	return cbor.ComputeCID(cbor.CodecDagCBOR, b), b, nil
}

// ReadCommit reads and decodes the commit block c.
func ReadCommit(store mst.BlockStore, c cbor.CID) (*repo.Commit, error) {
	b, err := store.GetBlock(c)
	if err != nil {
		return nil, fmt.Errorf("reading commit block: %w", err)
	}
	commit, err := DecodeCommit(b)
	if err != nil {
		return nil, fmt.Errorf("parsing commit block: %w", err)
	}
	return commit, nil
}

// ClockFor is the clock a repo's next commit rev is minted from: seeded from
// the current rev, as indigo's syntax.ClockFromTID did. indigo seeded a rev
// that is not a TID as zero (the wall clock); atmos's TID.Integer is
// unspecified for one, so such a rev gets a fresh clock.
func ClockFor(rev string) *atmos.TIDClock {
	t, err := atmos.ParseTID(rev)
	if err != nil {
		return atmos.NewTIDClock(0)
	}
	return atmos.ClockFromTID(t)
}

// Node is a decoded MST node with its entries' full keys.
type Node struct {
	CID  cbor.CID
	Data mst.NodeData
	Keys []string
}

// ReadNode reads and decodes the node block c.
func ReadNode(store mst.BlockStore, c cbor.CID) (*Node, error) {
	b, err := store.GetBlock(c)
	if err != nil {
		return nil, err
	}
	nd, err := mst.DecodeNodeData(b)
	if err != nil {
		return nil, fmt.Errorf("decoding MST node %s: %w", c, err)
	}
	keys := make([]string, len(nd.Entries))
	prev := ""
	for i, e := range nd.Entries {
		if e.PrefixLen < 0 || e.PrefixLen > len(prev) {
			return nil, fmt.Errorf("%w: node %s: prefix length out of range", mst.ErrInvalidTree, c)
		}
		keys[i] = prev[:e.PrefixLen] + string(e.KeySuffix)
		prev = keys[i]
	}
	return &Node{CID: c, Data: nd, Keys: keys}, nil
}

// children returns a node's child CIDs, left first.
func (n *Node) children() []cbor.CID {
	var out []cbor.CID
	if n.Data.Left.HasVal() {
		out = append(out, n.Data.Left.Val())
	}
	for _, e := range n.Data.Entries {
		if e.Right.HasVal() {
			out = append(out, e.Right.Val())
		}
	}
	return out
}

// PathNodes returns the node CIDs a search for key visits from root, root
// first, and the key's value if the search finds it. These are the nodes
// that prove the key's presence (or absence) under root.
func PathNodes(store mst.BlockStore, root cbor.CID, key string) ([]cbor.CID, *cbor.CID, error) {
	var path []cbor.CID
	c := root
	for range maxDepth {
		path = append(path, c)
		n, err := ReadNode(store, c)
		if err != nil {
			return nil, nil, err
		}
		child := n.Data.Left
		for i, k := range n.Keys {
			if key < k {
				break
			}
			if key == k {
				v := n.Data.Entries[i].Value
				return path, &v, nil
			}
			child = n.Data.Entries[i].Right
		}
		if !child.HasVal() {
			return path, nil, nil
		}
		c = child.Val()
	}
	return nil, nil, fmt.Errorf("%w: deeper than %d nodes", mst.ErrInvalidTree, maxDepth)
}

// coveringNodes returns the nodes that prove key under root and the keys on
// either side of it, as the reference's MST.getCoveringProof does.
func coveringNodes(store mst.BlockStore, root cbor.CID, key string) ([]cbor.CID, error) {
	nodes, val, err := PathNodes(store, root, key)
	if err != nil || val == nil {
		return nodes, err // the way to an absent key passes both
	}
	at, err := ReadNode(store, nodes[len(nodes)-1])
	if err != nil {
		return nil, err
	}
	last := func(n *Node, entries int) gt.Option[cbor.CID] {
		if entries == 0 {
			return n.Data.Left
		}
		return n.Data.Entries[entries-1].Right
	}
	i, _ := slices.BinarySearch(at.Keys, key)
	before, after := last(at, i), at.Data.Entries[i].Right
	for before.HasVal() || after.HasVal() {
		if len(nodes) > 2*maxDepth {
			return nil, fmt.Errorf("%w: deeper than %d nodes", mst.ErrInvalidTree, maxDepth)
		}
		if before.HasVal() {
			nodes = append(nodes, before.Val())
			n, err := ReadNode(store, before.Val())
			if err != nil {
				return nil, err
			}
			before = last(n, len(n.Data.Entries))
		}
		if after.HasVal() {
			nodes = append(nodes, after.Val())
			n, err := ReadNode(store, after.Val())
			if err != nil {
				return nil, err
			}
			after = n.Data.Left
		}
	}
	return nodes, nil
}

// WalkNodes visits every node reachable from root and every leaf value, in
// no particular order. A node reached twice is visited once.
func WalkNodes(store mst.BlockStore, root cbor.CID, node func(cbor.CID), leaf func(key string, val cbor.CID)) error {
	type item struct {
		c     cbor.CID
		depth int
	}
	seen := map[cbor.CID]bool{}
	stack := []item{{root, 0}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[it.c] {
			continue
		}
		seen[it.c] = true
		if it.depth >= maxDepth {
			return fmt.Errorf("%w: deeper than %d nodes", mst.ErrInvalidTree, maxDepth)
		}
		n, err := ReadNode(store, it.c)
		if err != nil {
			return err
		}
		if node != nil {
			node(it.c)
		}
		if leaf != nil {
			for i, e := range n.Data.Entries {
				leaf(n.Keys[i], e.Value)
			}
		}
		for _, ch := range n.children() {
			stack = append(stack, item{ch, it.depth + 1})
		}
	}
	return nil
}

// Diff is how a commit's tree differs from the one before it.
type Diff struct {
	// RemovedNodes are node CIDs reachable from the previous root and not
	// from the new one.
	RemovedNodes []cbor.CID
	// RemovedLeaves are the values held by the removed nodes. Each may
	// still be linked from the new tree (under the same or another key).
	RemovedLeaves []cbor.CID
	// NewNodes are node CIDs reachable from the new root that the commit
	// wrote, plus the first unchanged node on each path below them.
	NewNodes map[cbor.CID]bool
}

// DiffTrees compares the tree at prevRoot with the one at currRoot, reading
// only the nodes that differ. wrote reports whether the commit wrote a
// block: every node of the new tree it did not write is a node of the
// previous tree, so its subtree is shared and not walked.
func DiffTrees(store mst.BlockStore, prevRoot, currRoot cbor.CID, wrote func(cbor.CID) bool) (*Diff, error) {
	d := &Diff{NewNodes: map[cbor.CID]bool{}}
	type item struct {
		c     cbor.CID
		depth int
	}
	stack := []item{{currRoot, 0}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if d.NewNodes[it.c] {
			continue
		}
		d.NewNodes[it.c] = true
		if !wrote(it.c) {
			continue
		}
		if it.depth >= maxDepth {
			return nil, fmt.Errorf("%w: deeper than %d nodes", mst.ErrInvalidTree, maxDepth)
		}
		n, err := ReadNode(store, it.c)
		if err != nil {
			return nil, err
		}
		for _, ch := range n.children() {
			stack = append(stack, item{ch, it.depth + 1})
		}
	}
	seen := map[cbor.CID]bool{}
	stack = []item{{prevRoot, 0}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if d.NewNodes[it.c] || seen[it.c] {
			continue
		}
		seen[it.c] = true
		if it.depth >= maxDepth {
			return nil, fmt.Errorf("%w: deeper than %d nodes", mst.ErrInvalidTree, maxDepth)
		}
		n, err := ReadNode(store, it.c)
		if err != nil {
			return nil, err
		}
		d.RemovedNodes = append(d.RemovedNodes, it.c)
		for _, e := range n.Data.Entries {
			d.RemovedLeaves = append(d.RemovedLeaves, e.Value)
		}
		for _, ch := range n.children() {
			stack = append(stack, item{ch, it.depth + 1})
		}
	}
	return d, nil
}
