package repocore

import (
	"errors"
	"fmt"

	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
)

// Leaf is one key and value of a tree.
type Leaf struct {
	Key   string
	Value cbor.CID
}

// TreeCheck is what a lenient walk found in a stored tree that atmos may
// refuse to load. cocoon before atmos (indigo) could write such trees:
//
//   - an untrimmed root: indigo's remove kept an emptied root's height, so
//     a later insert of a lower key left an entry-less root over the real
//     top node;
//   - a non-maximal prefix: a node compressing a key against the previous
//     one less than they share, accepted by the old import;
//   - invalid keys: indigo checked only a key's length, and applyWrites did
//     not check the collection, so keys like "bad coll/k" got in.
type TreeCheck struct {
	// Leaves are the tree's keys and values in walk (in-order) order.
	Leaves []Leaf
	// Nodes are the CIDs of every node block in the tree.
	Nodes []cbor.CID

	UntrimmedRoot    bool
	NonMaximalPrefix bool
	InvalidKeys      []string
	// Misordered is set when the walk does not visit keys in strictly
	// increasing order: the tree's content is then ambiguous.
	Misordered bool
}

// CheckTree walks the tree at root leniently: it checks only what it needs
// to read the nodes (decoding, prefix bounds, depth, no shared or cyclic
// nodes) and records the problems TreeCheck lists. A missing node is an
// error; it is not repairable.
func CheckTree(store mst.BlockStore, root cbor.CID) (*TreeCheck, error) {
	tc := &TreeCheck{}
	seen := map[cbor.CID]bool{}
	var prev string
	first := true
	var visit func(c cbor.CID, depth int, isRoot bool) error
	visit = func(c cbor.CID, depth int, isRoot bool) error {
		if depth >= maxDepth {
			return fmt.Errorf("%w: deeper than %d nodes", mst.ErrInvalidTree, maxDepth)
		}
		if seen[c] {
			return fmt.Errorf("%w: node %s appears twice", mst.ErrInvalidTree, c)
		}
		seen[c] = true
		n, err := ReadNode(store, c)
		if err != nil {
			return err
		}
		tc.Nodes = append(tc.Nodes, c)
		if isRoot && len(n.Data.Entries) == 0 && n.Data.Left.HasVal() {
			tc.UntrimmedRoot = true
		}
		for i, e := range n.Data.Entries {
			if i > 0 && e.PrefixLen < len(n.Keys[i-1]) && len(e.KeySuffix) > 0 && e.KeySuffix[0] == n.Keys[i-1][e.PrefixLen] {
				tc.NonMaximalPrefix = true
			}
		}
		if n.Data.Left.HasVal() {
			if err := visit(n.Data.Left.Val(), depth+1, false); err != nil {
				return err
			}
		}
		for i, e := range n.Data.Entries {
			key := n.Keys[i]
			if !first && key <= prev {
				tc.Misordered = true
			}
			first, prev = false, key
			if !mst.IsValidMstKey(key) {
				tc.InvalidKeys = append(tc.InvalidKeys, key)
			}
			tc.Leaves = append(tc.Leaves, Leaf{Key: key, Value: e.Value})
			if e.Right.HasVal() {
				if err := visit(e.Right.Val(), depth+1, false); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := visit(root, 0, true); err != nil {
		return nil, err
	}
	return tc, nil
}

// ErrUnrepairable is returned by Repairable for a tree whose content cannot
// be carried over to a canonical tree as it is.
var ErrUnrepairable = errors.New("repository tree cannot be repaired")

// Repairable reports whether the tree's content is well defined: keys in
// strictly increasing order. A misordered tree answers lookups differently
// depending on the path taken, so there is no one set of leaves to keep.
func (tc *TreeCheck) Repairable() error {
	if tc.Misordered {
		return fmt.Errorf("%w: keys are not in order", ErrUnrepairable)
	}
	return nil
}

// NeedsRepair reports whether CheckTree found anything to repair.
func (tc *TreeCheck) NeedsRepair() bool {
	return tc.UntrimmedRoot || tc.NonMaximalPrefix || len(tc.InvalidKeys) > 0 || tc.Misordered
}

// Split separates the leaves a repaired tree keeps from those it drops:
// a key atmos refuses (mst.IsValidMstKey) cannot be in a tree it loads.
func (tc *TreeCheck) Split() (keep, drop []Leaf) {
	for _, l := range tc.Leaves {
		if mst.IsValidMstKey(l.Key) {
			keep = append(keep, l)
		} else {
			drop = append(drop, l)
		}
	}
	return keep, drop
}

// Problems names what CheckTree found, for logs.
func (tc *TreeCheck) Problems() []string {
	var out []string
	if tc.UntrimmedRoot {
		out = append(out, "untrimmed root")
	}
	if tc.NonMaximalPrefix {
		out = append(out, "non-maximal key prefix")
	}
	if len(tc.InvalidKeys) > 0 {
		out = append(out, "invalid keys")
	}
	if tc.Misordered {
		out = append(out, "misordered keys")
	}
	return out
}

// RebuildTree builds the canonical tree holding leaves, in a tree backed
// by store. It writes nothing; WriteBlocks (through CommitTree) does.
func RebuildTree(store mst.BlockStore, leaves []Leaf) (*mst.Tree, error) {
	tree := mst.NewTree(store)
	for _, l := range leaves {
		if err := tree.Insert(l.Key, l.Value); err != nil {
			return nil, fmt.Errorf("rebuilding tree: %w", err)
		}
	}
	return tree, nil
}
