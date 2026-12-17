package repomodel

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gitlab.com/yawning/secp256k1-voi/secec"
)

// Vectors from atproto-interop-tests (mst/key_heights.json,
// mst/common_prefix.json) and @atproto/repo's mst tests.
func TestMSTVectors(t *testing.T) {
	for key, want := range map[string]int{
		"": 0, "asdf": 0, "blue": 1, "2653ae71": 0, "88bfafc7": 2, "2a92d355": 4, "884976f5": 6,
		"app.bsky.feed.post/454397e440ec": 4, "app.bsky.feed.post/9adeb165882c": 8,
	} {
		if got := KeyHeight(key); got != want {
			t.Errorf("KeyHeight(%q) = %d, want %d", key, got, want)
		}
	}
	val, err := ParseCID("bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454")
	if err != nil {
		t.Fatal(err)
	}
	tree := func(keys ...string) map[string]CID {
		m := map[string]CID{}
		for _, k := range keys {
			m["com.example.record/"+k] = val
		}
		return m
	}
	for want, m := range map[string]map[string]CID{
		"bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm": nil,
		"bafyreibj4lsc3aqnrvphp5xmrnfoorvru4wynt6lwidqbm2623a6tatzdu": tree("3jqfcqzm3fo2j"),
		"bafyreih7wfei65pxzhauoibu3ls7jgmkju4bspy4t2ha2qdjnzqvoy33ai": tree("3jqfcqzm3fx2j"),
		"bafyreicmahysq4n6wfuxo522m6dpiy7z7qzym3dzs756t5n7nfdgccwq7m": tree("3jqfcqzm3fp2j", "3jqfcqzm3fr2j", "3jqfcqzm3fs2j", "3jqfcqzm3ft2j", "3jqfcqzm4fc2j"),
	} {
		if got, _ := BuildTree(m); got.String() != want {
			t.Errorf("root of %v is %s, want %s", slices.Sorted(maps.Keys(m)), got, want)
		}
	}
}

func TestCBOR(t *testing.T) {
	v := map[string]any{
		"a": int64(-1), "bb": []any{nil, true, false, "é", []byte{1}}, "c": SumCID(nil), "aaaaaaaaaaaaaaaaaaaaaaaaaa": int64(1 << 40), "": map[string]any{},
	}
	b := EncodeCBOR(v)
	got, err := DecodeCBOR(b)
	if err != nil || !reflect.DeepEqual(got, v) {
		t.Fatalf("round trip: %v, %v", got, err)
	}
	for i := range b {
		if _, err := DecodeCBOR(b[:i]); err == nil {
			t.Fatalf("accepted a truncated value of %d bytes", i)
		}
	}
	for name, bad := range map[string][]byte{
		"non-minimal integer": {0x18, 0x01},
		"unsorted keys":       {0xa2, 0x61, 'b', 0x01, 0x61, 'a', 0x01},
		"duplicate key":       {0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x01},
		"trailing bytes":      {0x01, 0x01},
		"indefinite length":   {0x9f, 0xff},
		"invalid UTF-8":       {0x61, 0xff},
	} {
		if _, err := DecodeCBOR(bad); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestTID(t *testing.T) {
	now := uint64(time.Now().UnixMicro())
	a, b := TID(now, 5), TID(now+1, 0)
	if !ValidTID(a) || a >= b || TIDMicros(a) != now {
		t.Fatalf("TID(%d) = %s then %s, back to %d", now, a, b, TIDMicros(a))
	}
	if ValidTID("legacy") || ValidTID("zzzzzzzzzzzzz") {
		t.Fatal("accepted an invalid TID")
	}
}

func randomRecords(r *rand.Rand, n int) map[string]CID {
	m := map[string]CID{}
	for range n {
		m[fmt.Sprintf("com.example.coll%d/%x", r.IntN(3), r.IntN(400))] = SumCID(fmt.Append(nil, r.IntN(50)))
	}
	return m
}

// randomOps changes before and returns the result and the ops between.
func randomOps(r *rand.Rand, before map[string]CID) (map[string]CID, []RepoOp) {
	after := maps.Clone(before)
	keys := slices.Sorted(maps.Keys(before))
	for range 1 + r.IntN(6) {
		if len(keys) > 0 && r.IntN(2) == 0 {
			k := keys[r.IntN(len(keys))]
			if delete(after, k); r.IntN(2) == 0 {
				after[k] = SumCID(fmt.Append(nil, "new", r.IntN(50)))
			}
		} else {
			maps.Copy(after, randomRecords(r, 1))
		}
	}
	var ops []RepoOp
	for k, c := range after {
		if before[k] == "" {
			ops = append(ops, RepoOp{Action: "create", Path: k, CID: c})
		} else if before[k] != c {
			ops = append(ops, RepoOp{Action: "update", Path: k, CID: c, Prev: before[k]})
		}
	}
	for k, c := range before {
		if after[k] == "" {
			ops = append(ops, RepoOp{Action: "delete", Path: k, Prev: c})
		}
	}
	return after, ops
}

// TestInvert undoes random ops on the new tree, from all of its blocks and
// from random subsets. The answer is the old tree or "insufficient", never
// another tree; and a wrong op list never gives the old tree.
func TestInvert(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	partial, refused := 0, 0
	for i := range 1500 {
		before := randomRecords(r, r.IntN(60))
		after, ops := randomOps(r, before)
		old, _ := BuildTree(before)
		root, blocks := BuildTree(after)
		if records, _, err := LoadTree(blocks, root); err != nil || !maps.Equal(records, after) {
			t.Fatalf("%d: LoadTree: %v", i, err)
		}
		if got, err := Invert(blocks, root, ops); err != nil || got != old {
			t.Fatalf("%d: inverting %v gives %s, %v; want %s", i, ops, got, err, old)
		}
		some := maps.Clone(blocks)
		for c := range some {
			if r.IntN(4) == 0 {
				delete(some, c)
			}
		}
		got, err := Invert(some, root, ops)
		var short errInsufficient
		switch {
		case err == nil && got != old:
			t.Fatalf("%d: a partial tree inverts to %s, want %s", i, got, old)
		case err == nil && len(some) < len(blocks):
			partial++
		case err != nil && !errors.As(err, &short):
			t.Fatalf("%d: %v", i, err)
		case err != nil:
			refused++
		}
		if len(ops) > 0 {
			if got, err := Invert(blocks, root, ops[1:]); err == nil && got == old {
				t.Fatalf("%d: undoing only %d of %d ops still gives the old tree", i, len(ops)-1, len(ops))
			}
		}
	}
	if partial < 50 || refused < 50 {
		t.Fatalf("only %d partial trees sufficed and %d did not: the test is blind", partial, refused)
	}
}

// commitFrame makes a #commit frame for the change from before to after.
func commitFrame(t *testing.T, key *secec.PrivateKey, seq int64, since string, before, after map[string]CID, ops []RepoOp, values Blocks, edit func(map[string]any)) (frame []byte, rev string) {
	t.Helper()
	rev = TID(TIDMicros(since)+1000, 0)
	old, _ := BuildTree(before)
	root, nodes := BuildTree(after)
	head, commit, err := SignCommit("did:plc:x", rev, root, key)
	if err != nil {
		t.Fatal(err)
	}
	blocks := []Block{{head, commit}}
	for c, b := range nodes {
		blocks = append(blocks, Block{c, b})
	}
	var list []any
	for _, op := range ops {
		m := map[string]any{"action": op.Action, "path": op.Path, "cid": nil}
		if op.CID != "" {
			m["cid"] = op.CID
			if !slices.ContainsFunc(blocks, func(b Block) bool { return b.CID == op.CID }) {
				blocks = append(blocks, Block{op.CID, values[op.CID]})
			}
		}
		if op.Prev != "" {
			m["prev"] = op.Prev
		}
		list = append(list, m)
	}
	body := map[string]any{
		"seq": seq, "rebase": false, "tooBig": false, "repo": "did:plc:x", "commit": head, "rev": rev, "since": since,
		"blocks": WriteCAR([]CID{head}, blocks), "ops": list, "blobs": []any{}, "prevData": old, "time": "2026-01-01T00:00:00.000Z",
	}
	if edit != nil {
		edit(body)
	}
	return append(EncodeCBOR(map[string]any{"op": int64(1), "t": "#commit"}), EncodeCBOR(body)...), rev
}

// TestConsumer follows a valid stream, and refuses each defect a server bug
// could put in it.
func TestConsumer(t *testing.T) {
	key, err := secec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := secec.GenerateKey()
	r := rand.New(rand.NewPCG(3, 4))
	values := Blocks{}
	for i := range 50 {
		values.put(fmt.Append(nil, i))
		values.put(fmt.Append(nil, "new", i))
	}
	records := map[string]CID{}
	since := TID(uint64(time.Now().UnixMicro()), 0)
	_, empty := BuildTree(nil)
	head, commit, _ := SignCommit("did:plc:x", since, EmptyTree, key)
	c := NewConsumer(func(string) *secec.PublicKey { return key.PublicKey() })
	apply := func(c *Consumer, frame []byte) error {
		e, err := ParseFrame(frame)
		if err != nil {
			return err
		}
		return c.Apply(e)
	}
	control := func(typ string, body map[string]any) []byte {
		body["did"], body["time"] = "did:plc:x", "2026-01-01T00:00:00Z"
		return append(EncodeCBOR(map[string]any{"op": int64(1), "t": typ}), EncodeCBOR(body)...)
	}
	for _, f := range [][]byte{
		control("#account", map[string]any{"seq": int64(1), "active": true}),
		control("#sync", map[string]any{"seq": int64(2), "rev": since, "blocks": WriteCAR([]CID{head}, []Block{{head, commit}})}),
	} {
		if err := apply(c, f); err != nil {
			t.Fatal(err)
		}
	}
	c.Repos["did:plc:x"].Records, c.Repos["did:plc:x"].Blocks = map[string]CID{}, empty
	c.Repos["did:plc:x"].Blocks[head] = commit

	defects := map[string]func(map[string]any){
		"seq repeated":      func(b map[string]any) { b["seq"] = b["seq"].(int64) - 1 },
		"since skipped":     func(b map[string]any) { b["since"] = TID(1, 0) },
		"since null":        func(b map[string]any) { b["since"] = nil },
		"prevData wrong":    func(b map[string]any) { b["prevData"] = SumCID(nil) },
		"prevData missing":  func(b map[string]any) { delete(b, "prevData") },
		"rev wrong":         func(b map[string]any) { b["rev"] = TID(1, 0) },
		"commit wrong":      func(b map[string]any) { b["commit"] = SumCID(nil) },
		"op missing":        func(b map[string]any) { b["ops"] = b["ops"].([]any)[1:] },
		"op repeated":       func(b map[string]any) { b["ops"] = append(b["ops"].([]any), b["ops"].([]any)[0]) },
		"op action wrong":   func(b map[string]any) { b["ops"].([]any)[0].(map[string]any)["action"] = "rename" },
		"unknown field":     func(b map[string]any) { b["extra"] = true },
		"root node missing": func(b map[string]any) { dropBlock(b, dataOf(b)) },
		"record missing": func(b map[string]any) {
			for _, op := range b["ops"].([]any) {
				if c, ok := op.(map[string]any)["cid"].(CID); ok {
					dropBlock(b, c)
					return
				}
			}
			b["ops"] = nil // all deletes: spoil it some other way
		},
		"commit not signed": func(b map[string]any) { resign(b, other) },
		"stray block": func(b map[string]any) {
			car, _ := ParseCAR(b["blocks"].([]byte))
			b["blocks"] = WriteCAR(car.Roots, append(car.Blocks, Block{SumCID([]byte("stray")), []byte("stray")}))
		},
	}
	seq := int64(2)
	for range 60 {
		after, ops := randomOps(r, records)
		seq++
		if len(ops) > 0 {
			for name, edit := range defects {
				bad, _ := commitFrame(t, key, seq, since, records, after, ops, values, edit)
				if err := apply(c.Clone(), bad); err == nil {
					t.Fatalf("accepted a commit with defect %q", name)
				}
			}
		}
		good, rev := commitFrame(t, key, seq, since, records, after, ops, values, nil)
		if err := apply(c, good); err != nil {
			t.Fatal(err)
		}
		since, records = rev, after
	}
	if got := c.Repos["did:plc:x"]; !maps.Equal(got.Records, records) {
		t.Fatal("the consumer's records differ")
	}
}

func dropBlock(b map[string]any, c CID) {
	car, _ := ParseCAR(b["blocks"].([]byte))
	b["blocks"] = WriteCAR(car.Roots, slices.DeleteFunc(car.Blocks, func(b Block) bool { return b.CID == c }))
}

// dataOf is the tree root the body's commit names.
func dataOf(b map[string]any) CID {
	car, _ := ParseCAR(b["blocks"].([]byte))
	v, _ := DecodeCBOR(car.Blocks[0].Data)
	return v.(map[string]any)["data"].(CID)
}

func resign(b map[string]any, key *secec.PrivateKey) {
	car, _ := ParseCAR(b["blocks"].([]byte))
	head, commit, _ := SignCommit("did:plc:x", b["rev"].(string), dataOf(b), key)
	car.Blocks[0] = Block{head, commit}
	b["commit"], b["blocks"] = head, WriteCAR([]CID{head}, car.Blocks)
}

func TestVerifyRepo(t *testing.T) {
	key, _ := secec.GenerateKey()
	blocks := Blocks{}
	records := map[string]CID{}
	for i := range 40 {
		records[fmt.Sprintf("com.example.a/%d", i)] = blocks.put(EncodeCBOR(map[string]any{"i": int64(i)}))
	}
	root, nodes := BuildTree(records)
	maps.Copy(blocks, nodes)
	head, commit, _ := SignCommit("did:plc:x", TID(1<<50, 0), root, key)
	blocks[head] = commit
	if _, got, err := VerifyRepo(blocks, head, key.PublicKey()); err != nil || !maps.Equal(got, records) {
		t.Fatal(err)
	}
	for c := range blocks {
		less := maps.Clone(blocks)
		delete(less, c)
		if _, _, err := VerifyRepo(less, head, key.PublicKey()); err == nil {
			t.Fatalf("accepted a repo without %s", c)
		}
	}
	more := maps.Clone(blocks)
	more.put([]byte("left over"))
	if _, _, err := VerifyRepo(more, head, key.PublicKey()); err == nil || !strings.Contains(err.Error(), "not reachable") {
		t.Fatalf("a left-over block: %v", err)
	}
	// An empty node above the root is how old cocoon left a tree.
	high := blocks.put(EncodeCBOR(map[string]any{"e": []any{}, "l": root}))
	if _, _, err := LoadTree(blocks, high); err == nil {
		t.Fatal("accepted a tree with an empty root above its entries")
	}
	if !bytes.Equal(WriteCAR([]CID{head}, []Block{{head, commit}}), WriteCAR([]CID{head}, []Block{{head, commit}})) {
		t.Fatal("WriteCAR is not deterministic")
	}
}
