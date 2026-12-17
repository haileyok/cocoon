package repomodel

import (
	"crypto/sha256"
	"fmt"
	"math/bits"
	"slices"
	"sort"
	"strings"
)

// Blocks are content-addressed blocks.
type Blocks map[CID][]byte

func (b Blocks) put(data []byte) CID {
	c := SumCID(data)
	b[c] = data
	return c
}

// KeyHeight is the MST layer of a key: how many pairs of leading zero bits
// its SHA-256 has.
func KeyHeight(key string) int {
	zeros := 0
	for _, b := range sha256.Sum256([]byte(key)) {
		zeros += bits.LeadingZeros8(b)
		if b != 0 {
			break
		}
	}
	return zeros / 2
}

// item is a leaf, or (key "") a subtree whose node is not to hand. It is
// how a whole or partial tree is written out flat, in key order.
type item struct {
	key   string
	val   CID
	stub  CID
	layer int // a leaf's key height, or the stub node's layer
}

// BuildTree returns the canonical MST holding records (path to record CID)
// and its nodes.
func BuildTree(records map[string]CID) (CID, Blocks) {
	items := make([]item, 0, len(records))
	for k, v := range records {
		items = append(items, item{key: k, val: v, layer: KeyHeight(k)})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].key < items[j].key })
	nodes := Blocks{}
	root, err := buildItems(items, nodes)
	if err != nil {
		panic(err) // only stubs can fail
	}
	return root, nodes
}

// errInsufficient marks a partial tree that does not hold enough nodes to
// compute what was asked of it.
type errInsufficient string

func (e errInsufficient) Error() string { return "insufficient proof: " + string(e) }

func buildItems(items []item, nodes Blocks) (CID, error) {
	if len(items) == 0 {
		return nodes.put(EncodeCBOR(map[string]any{"e": []any{}, "l": nil})), nil
	}
	if len(items) == 1 && items[0].key == "" {
		// The whole tree is one unseen node. A relay takes it as the root:
		// it cannot see whether the node should have been trimmed.
		return items[0].stub, nil
	}
	top := 0
	for _, it := range items {
		top = max(top, it.layer)
	}
	root, err := buildLayer(items, top, nodes)
	if err != nil {
		return "", err
	}
	return root.(CID), nil
}

// buildLayer returns the CID of the node at layer holding items, or nil.
func buildLayer(items []item, layer int, nodes Blocks) (any, error) {
	if len(items) == 0 {
		return nil, nil
	}
	if items[0].key == "" && items[0].layer == layer {
		if len(items) > 1 {
			return nil, errInsufficient(fmt.Sprintf("a node at layer %d must be merged but is not given", layer))
		}
		return items[0].stub, nil
	}
	var entries []any
	var left any
	prevKey := ""
	for start := 0; ; {
		end := start
		for end < len(items) && (items[end].key == "" || items[end].layer < layer) {
			if items[end].key == "" && items[end].layer >= layer {
				return nil, errInsufficient(fmt.Sprintf("a node at layer %d must be merged but is not given", layer))
			}
			end++
		}
		child, err := buildLayer(items[start:end], layer-1, nodes)
		if err != nil {
			return nil, err
		}
		if len(entries) == 0 {
			left = child
		} else {
			entries[len(entries)-1].(map[string]any)["t"] = child
		}
		if end == len(items) {
			break
		}
		it := items[end]
		if it.layer != layer {
			return nil, fmt.Errorf("key %q of layer %d under a node at layer %d", it.key, it.layer, layer)
		}
		p := 0
		for p < len(prevKey) && p < len(it.key) && prevKey[p] == it.key[p] {
			p++
		}
		entries = append(entries, map[string]any{"p": p, "k": []byte(it.key[p:]), "v": it.val, "t": nil})
		prevKey = it.key
		start = end + 1
	}
	if entries == nil {
		entries = []any{}
	}
	return nodes.put(EncodeCBOR(map[string]any{"e": entries, "l": left})), nil
}

// treeNode is a decoded MST node.
type treeNode struct {
	left any // nil or CID
	keys []string
	vals []CID
	subs []any // nil or CID, the subtree right of each key
}

func decodeNode(data []byte) (*treeNode, error) {
	v, err := DecodeCBOR(data)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 2 {
		return nil, fmt.Errorf("MST node is not an {e, l} map")
	}
	link := func(m map[string]any, k string) (any, error) {
		v, ok := m[k]
		if !ok {
			return nil, fmt.Errorf("MST node lacks %q", k)
		}
		if v == nil {
			return nil, nil
		}
		c, ok := v.(CID)
		if !ok {
			return nil, fmt.Errorf("MST node %q is a %T", k, v)
		}
		return c, nil
	}
	n := &treeNode{}
	if n.left, err = link(m, "l"); err != nil {
		return nil, err
	}
	entries, ok := m["e"].([]any)
	if !ok {
		return nil, fmt.Errorf("MST node entries are a %T", m["e"])
	}
	prev := ""
	for _, ev := range entries {
		e, ok := ev.(map[string]any)
		if !ok || len(e) != 4 {
			return nil, fmt.Errorf("MST entry is not a {k, p, t, v} map")
		}
		p, ok1 := e["p"].(int64)
		k, ok2 := e["k"].([]byte)
		val, ok3 := e["v"].(CID)
		if !ok1 || !ok2 || !ok3 || p < 0 || p > int64(len(prev)) {
			return nil, fmt.Errorf("malformed MST entry %v", e)
		}
		sub, err := link(e, "t")
		if err != nil {
			return nil, err
		}
		prev = prev[:p] + string(k)
		n.keys = append(n.keys, prev)
		n.vals = append(n.vals, val)
		n.subs = append(n.subs, sub)
	}
	return n, nil
}

// flatten writes the tree at root out in key order. A node blocks does not
// hold is a stub if allowStubs, else an error. visit, when not nil, is
// called with each node read.
func flatten(blocks Blocks, root CID, allowStubs bool, visit func(CID)) ([]item, error) {
	var out []item
	seen := map[CID]bool{}
	var walk func(c CID, layer int) error
	walk = func(c CID, layer int) error {
		data, ok := blocks[c]
		if !ok {
			if !allowStubs {
				return fmt.Errorf("MST node %s is missing", c)
			}
			out = append(out, item{stub: c, layer: layer})
			return nil
		}
		if seen[c] {
			return fmt.Errorf("MST node %s appears twice", c)
		}
		seen[c] = true
		if visit != nil {
			visit(c)
		}
		n, err := decodeNode(data)
		if err != nil {
			return fmt.Errorf("MST node %s: %w", c, err)
		}
		if n.left != nil {
			if err := walk(n.left.(CID), layer-1); err != nil {
				return err
			}
		}
		for i, k := range n.keys {
			out = append(out, item{key: k, val: n.vals[i], layer: KeyHeight(k)})
			if n.subs[i] != nil {
				if err := walk(n.subs[i].(CID), layer-1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	data, ok := blocks[root]
	if !ok {
		return nil, errInsufficient(fmt.Sprintf("the root node %s is not given", root))
	}
	n, err := decodeNode(data)
	if err != nil {
		return nil, fmt.Errorf("MST root %s: %w", root, err)
	}
	layer := 0
	if len(n.keys) > 0 {
		layer = KeyHeight(n.keys[0])
	}
	if err := walk(root, layer); err != nil {
		return nil, err
	}
	last := ""
	for _, it := range out {
		if it.key == "" {
			continue
		}
		if it.key <= last {
			return nil, fmt.Errorf("MST key %q after %q", it.key, last)
		}
		last = it.key
	}
	return out, nil
}

// LoadTree reads the whole tree at root and checks it is the canonical tree
// for its keys. It returns the records and the node CIDs.
func LoadTree(blocks Blocks, root CID) (map[string]CID, map[CID]bool, error) {
	nodes := map[CID]bool{}
	items, err := flatten(blocks, root, false, func(c CID) { nodes[c] = true })
	if err != nil {
		return nil, nil, err
	}
	records := make(map[string]CID, len(items))
	for _, it := range items {
		records[it.key] = it.val
	}
	if want, _ := BuildTree(records); want != root {
		return nil, nil, fmt.Errorf("tree %s is not canonical: its %d records give %s", root, len(records), want)
	}
	return records, nodes, nil
}

// Lookup finds key in the tree at root, reading only the nodes a search
// visits. A node missing on the way is an error.
func Lookup(blocks Blocks, root CID, key string, visit func(CID)) (CID, bool, error) {
	for c := root; ; {
		data, ok := blocks[c]
		if !ok {
			return "", false, errInsufficient(fmt.Sprintf("node %s on the path to %s is not given", c, key))
		}
		if visit != nil {
			visit(c)
		}
		n, err := decodeNode(data)
		if err != nil {
			return "", false, err
		}
		next := n.left
		for i, k := range n.keys {
			if k == key {
				return n.vals[i], true, nil
			}
			if k > key {
				break
			}
			next = n.subs[i]
		}
		if next == nil {
			return "", false, nil
		}
		c = next.(CID)
	}
}

// Invert undoes ops on the (possibly partial) tree at root and returns the
// root of the tree before them. It fails if an op does not match the tree,
// or if blocks does not hold enough of the tree to tell. As in the relay, the
// ops are undone one at a time, deletes first and then by path, and the tree
// in between has to be known too.
func Invert(blocks Blocks, root CID, ops []RepoOp) (CID, error) {
	items, err := flatten(blocks, root, true, nil)
	if err != nil {
		return "", err
	}
	ops = slices.Clone(ops)
	slices.SortFunc(ops, func(a, b RepoOp) int {
		if (a.CID == "") != (b.CID == "") {
			if a.CID == "" {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Path, b.Path)
	})
	for _, op := range ops {
		// at is the first item that is not a leaf below op.Path. A stub
		// next to it hides keys that may include op.Path.
		at, hidden := 0, false
		for at < len(items) && (items[at].key == "" || items[at].key < op.Path) {
			hidden = items[at].key == ""
			at++
		}
		found := at < len(items) && items[at].key == op.Path
		if !found && hidden {
			return "", errInsufficient("the nodes around " + op.Path + " are not given")
		}
		switch {
		case op.CID != "" && (!found || items[at].val != op.CID):
			return "", fmt.Errorf("op %s %s: the tree does not hold %s there", op.Action, op.Path, op.CID)
		case op.CID == "" && found:
			return "", fmt.Errorf("op %s %s: the tree still holds the key", op.Action, op.Path)
		}
		switch {
		case op.CID != "" && op.Prev == "": // undo a create
			items = append(items[:at:at], items[at+1:]...)
		case op.CID != "": // undo an update
			items[at].val = op.Prev
		default: // undo a delete
			items = append(items[:at:at], append([]item{{key: op.Path, val: op.Prev, layer: KeyHeight(op.Path)}}, items[at:]...)...)
		}
		if _, err := buildItems(items, Blocks{}); err != nil {
			return "", fmt.Errorf("undoing op %s %s: %w", op.Action, op.Path, err)
		}
	}
	return buildItems(items, Blocks{})
}
