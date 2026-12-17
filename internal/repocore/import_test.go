package repocore

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	"gitlab.com/yawning/secp256k1-voi/secec"
)

const importDID = "did:plc:importimportimportimpor"

// looseNode is an MST node that needn't make sense.
type looseNode struct {
	left    *looseNode
	entries []looseEntry
}

type looseEntry struct {
	prefix int
	suffix []byte
	value  repomodel.CID
	right  *looseNode
}

func (n *looseNode) encode(blocks repomodel.Blocks) any {
	if n == nil {
		return nil
	}
	entries := []any{}
	for _, e := range n.entries {
		entries = append(entries, map[string]any{"k": e.suffix, "p": int64(e.prefix), "t": e.right.encode(blocks), "v": e.value})
	}
	b := repomodel.EncodeCBOR(map[string]any{"e": entries, "l": n.left.encode(blocks)})
	c := repomodel.SumCID(b)
	blocks[c] = b
	return c
}

func looseTree(t *testing.T, blocks repomodel.Blocks, c repomodel.CID) *looseNode {
	t.Helper()
	v, err := repomodel.DecodeCBOR(blocks[c])
	if err != nil {
		t.Fatal(err)
	}
	child := func(v any) *looseNode {
		if v == nil {
			return nil
		}
		return looseTree(t, blocks, v.(repomodel.CID))
	}
	m := v.(map[string]any)
	n := &looseNode{left: child(m["l"])}
	for _, e := range m["e"].([]any) {
		e := e.(map[string]any)
		n.entries = append(n.entries, looseEntry{prefix: int(e["p"].(int64)), suffix: e["k"].([]byte), value: e["v"].(repomodel.CID), right: child(e["t"])})
	}
	return n
}

func (n *looseNode) all() []*looseNode {
	if n == nil {
		return nil
	}
	out := append([]*looseNode{n}, n.left.all()...)
	for _, e := range n.entries {
		out = append(out, e.right.all()...)
	}
	return out
}

// spoil changes one thing in the tree, and returns its new root.
func spoil(r *rand.Rand, root *looseNode) *looseNode {
	all := root.all()
	n, other := all[r.IntN(len(all))], all[r.IntN(len(all))]
	i := 0
	if len(n.entries) > 0 {
		i = r.IntN(len(n.entries))
	}
	inEntry := len(n.entries) > 0
	switch r.IntN(12) {
	case 0:
		if inEntry {
			n.entries = slices.Delete(n.entries, i, i+1)
		}
	case 1:
		if inEntry {
			n.entries[i].prefix += r.IntN(5) - 2
			n.entries[i].prefix = max(0, n.entries[i].prefix)
		}
	case 2:
		if inEntry && n.entries[i].prefix > 0 { // the same key, less compressed
			e := &n.entries[i]
			var key []byte
			for _, b := range n.entries[:i+1] {
				key = append(key[:min(len(key), b.prefix)], b.suffix...)
			}
			e.prefix--
			e.suffix = key[min(len(key), e.prefix):]
		}
	case 3:
		if j := r.IntN(len(n.entries) + 1); inEntry && j < len(n.entries) {
			n.entries[i], n.entries[j] = n.entries[j], n.entries[i]
		}
	case 4:
		n.left = nil
	case 5:
		if inEntry {
			n.entries[i].right = nil
		}
	case 6:
		return &looseNode{left: root}
	case 7: // a node that holds nothing, above another
		if inEntry && n.entries[i].right != nil {
			n.entries[i].right = &looseNode{left: n.entries[i].right}
		} else if n.left != nil {
			n.left = &looseNode{left: n.left}
		}
	case 8:
		n.entries = nil
	case 9:
		if inEntry {
			n.entries[i].suffix = append(slices.Clone(n.entries[i].suffix), "x/ \xff"[r.IntN(4)])
		}
	case 10:
		if !slices.Contains(other.all(), n) { // no cycle
			n.left = other
		}
	case 11:
		return n
	}
	return root
}

func atmosCID(t *testing.T, c repomodel.CID) cbor.CID {
	t.Helper()
	a, err := cbor.ParseCIDBytes([]byte(c))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// walkTree replaces mst.Tree's LoadAll, which needs too much memory for a
// client's tree. Both must take and refuse the same trees.
func TestWalkTreeAgreesWithLoadAll(t *testing.T) {
	refused, taken := 0, 0
	for seed := range uint64(4000) {
		r := rand.New(rand.NewPCG(seed, 1))
		recs := map[string]repomodel.CID{}
		for i := range 1 + r.IntN(60) {
			recs[fmt.Sprintf("a.b.%c/%d", 'a'+rune(r.IntN(3)), r.IntN(1000))] = repomodel.SumCID([]byte{byte(i)})
		}
		blocks := repomodel.Blocks{}
		rootCID, nodes := repomodel.BuildTree(recs)
		root := looseTree(t, nodes, rootCID)
		for range r.IntN(3) {
			root = spoil(r, root)
		}
		c := atmosCID(t, root.encode(blocks).(repomodel.CID))
		store := mst.NewMemBlockStore()
		for bc, b := range blocks {
			if r.IntN(400) == 0 {
				continue // missing
			}
			if err := store.PutBlock(atmosCID(t, bc), b); err != nil {
				t.Fatal(err)
			}
		}
		var want, got []Leaf
		wantErr := mst.LoadTree(store, c).Walk(func(k string, v cbor.CID) error { want = append(want, Leaf{k, v}); return nil })
		gotErr := walkTree(store, c, func(k string, v cbor.CID) error { got = append(got, Leaf{k, v}); return nil })
		if (wantErr == nil) != (gotErr == nil) || errors.Is(wantErr, mst.ErrInvalidTree) != errors.Is(gotErr, mst.ErrInvalidTree) ||
			errors.Is(wantErr, mst.ErrBlockNotFound) != errors.Is(gotErr, mst.ErrBlockNotFound) {
			t.Fatalf("seed %d: LoadAll says %v, walkTree %v", seed, wantErr, gotErr)
		}
		if wantErr != nil {
			refused++
			continue
		}
		taken++
		if !slices.Equal(want, got) {
			t.Fatalf("seed %d: the leaves differ", seed)
		}
	}
	if refused < 500 || taken < 500 {
		t.Fatalf("%d trees refused and %d taken; that tests one side only", refused, taken)
	}
}

func importCAR(t testing.TB, records map[string][]byte, extra repomodel.Blocks) []byte {
	t.Helper()
	leaves, blocks := map[string]repomodel.CID{}, repomodel.Blocks{}
	for k, v := range records {
		c := repomodel.SumCID(v)
		leaves[k], blocks[c] = c, v
	}
	root, nodes := repomodel.BuildTree(leaves)
	key, err := secec.NewPrivateKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	head, commit, err := repomodel.SignCommit(importDID, repomodel.TID(1_700_000_000_000_000, 1), root, key)
	if err != nil {
		t.Fatal(err)
	}
	list := []repomodel.Block{{CID: head, Data: commit}}
	for _, m := range []repomodel.Blocks{blocks, nodes, extra} {
		for c, b := range m {
			list = append(list, repomodel.Block{CID: c, Data: b})
		}
	}
	return repomodel.WriteCAR([]repomodel.CID{head}, list)
}

// The blocks of a CAR are found in its bytes. What its reader refuses must
// still be refused, whichever byte is wrong.
func TestReadImportRefusesWhatTheCARReaderRefuses(t *testing.T) {
	records := map[string][]byte{}
	for i := range 20 {
		records[fmt.Sprintf("a.b.c/%d", i)] = repomodel.EncodeCBOR(map[string]any{"$type": "a.b.c", "n": int64(i)})
	}
	car := importCAR(t, records, nil)
	read := func(body []byte) error {
		r, err := carutil.NewReader(bytes.NewReader(body))
		for err == nil {
			_, err = r.Next()
		}
		return err
	}
	if _, err := ReadImport(t.Context(), car, importDID); err != nil {
		t.Fatal(err)
	}
	for i := range car {
		for _, flip := range []byte{0x01, 0x80, 0xff} {
			body := bytes.Clone(car)
			body[i] ^= flip
			_, err := ReadImport(t.Context(), body, importDID)
			if refused := read(body); refused.Error() != "EOF" && err == nil {
				t.Errorf("byte %d ^ %x: accepted, but the reader says %v", i, flip, refused)
			}
		}
		if _, err := ReadImport(t.Context(), car[:i], importDID); err == nil {
			t.Errorf("accepted without the last %d bytes", len(car)-i)
		}
	}
}

// What a CAR holds doesn't decide how much memory it takes beside its bytes:
// with the decoded blocks, the tree and the records it was up to 20 times as
// much.
func TestReadImportTakesLittleMemory(t *testing.T) {
	const n = 20_000
	long := string(bytes.Repeat([]byte{'k'}, 400))
	tiny, deep, junk := map[string][]byte{}, map[string][]byte{}, repomodel.Blocks{}
	for i := range n {
		v := repomodel.EncodeCBOR(map[string]any{"n": int64(i)})
		tiny[fmt.Sprintf("a.b.c/%d", i)] = v
		deep[fmt.Sprintf("a.b.c/%s%d", long, i)] = v
		junk[repomodel.SumCID(v)] = v
	}
	for name, car := range map[string][]byte{
		"tiny records": importCAR(t, tiny, nil),
		"long keys":    importCAR(t, deep, nil),
		"stray blocks": importCAR(t, nil, junk),
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		im, err := ReadImport(t.Context(), car, importDID)
		if err != nil {
			t.Fatal(err)
		}
		runtime.GC()
		runtime.ReadMemStats(&after)
		if grown := int64(after.HeapAlloc) - int64(before.HeapAlloc); grown > int64(len(car))/4 {
			t.Errorf("%s: a CAR of %d KB takes %d KB more", name, len(car)>>10, grown>>10)
		}
		runtime.KeepAlive(im)
	}
}

// Each block that the tree reaches comes once, in the order of the CIDs.
func TestImportBlocks(t *testing.T) {
	v := repomodel.EncodeCBOR(map[string]any{"n": int64(1)})
	stray := repomodel.EncodeCBOR(map[string]any{"n": int64(2)})
	recs := map[string][]byte{"a.b.c/same": v, "a.b.c/same2": v}
	for i := range 50 {
		recs[fmt.Sprintf("a.b.c/%d", i)] = repomodel.EncodeCBOR(map[string]any{"n": int64(i + 10)})
	}
	car := importCAR(t, recs, repomodel.Blocks{repomodel.SumCID(stray): stray})
	parsed, err := repomodel.ParseCAR(car)
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(parsed.Blocks, func(a, b repomodel.Block) int { return strings.Compare(string(b.CID), string(a.CID)) })
	twice := repomodel.WriteCAR(parsed.Roots, append(slices.Clone(parsed.Blocks), parsed.Blocks...))
	im, err := ReadImport(t.Context(), twice, importDID)
	if err != nil {
		t.Fatal(err)
	}
	var got, want []string
	for b := range im.Blocks() {
		got = append(got, b.CID.String())
	}
	for _, b := range slices.Backward(parsed.Blocks) {
		if b.CID != parsed.Roots[0] && b.CID != repomodel.SumCID(stray) {
			want = append(want, b.CID.String())
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("blocks %v, want %v", got, want)
	}
}
