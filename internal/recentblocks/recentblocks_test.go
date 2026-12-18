package recentblocks

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"testing"

	"github.com/jcalabro/atmos/cbor"
)

func entry(kind byte, rev string, data []byte) Entry {
	return Entry{Kind: kind, Rev: rev, CID: cbor.ComputeCID(cbor.CodecDagCBOR, data), Data: data}
}

func TestRow(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	for n := range 40 {
		var entries []Entry
		for i := range n {
			data := make([]byte, r.IntN(300))
			for j := range data {
				data[j] = byte(r.Uint32())
			}
			entries = append(entries, entry([]byte{Record, Node}[r.IntN(2)], fmt.Sprintf("3kaaaaaaaa%03d", i/3), data))
		}
		commit := entry(Commit, "3kaaaaaaaa999", []byte{0xa5, byte(n)})
		entries = append(entries, commit)
		root := commit.CID.Bytes()
		size := r.IntN(2 * Size(entries))
		row, err := Encode(entries, size)
		if err != nil {
			t.Fatal(err)
		}
		if len(row) != max(size, Size(entries)) {
			t.Fatalf("a row for %d bytes in %d has %d", Size(entries), size, len(row))
		}
		if got := string(row[OldestRev-1 : OldestRev-1+RevSize]); got != entries[0].Rev {
			t.Fatalf("the oldest rev is %q, want %q", got, entries[0].Rev)
		}
		got, err := Decode(root, row)
		if err != nil || Check(got) != nil || !reflect.DeepEqual(got, entries) {
			t.Fatalf("%d blocks: other ones, %v", n, err)
		}
		if _, err := Decode(entry(Commit, "", []byte("another")).CID.Bytes(), row); !errors.Is(err, ErrDamaged) {
			t.Fatalf("a row of another head: %v", err)
		}
		used := Size(entries)
		for range 200 {
			bad := bytes.Clone(row)
			if at := r.IntN(used); r.IntN(2) == 0 {
				bad[at] ^= 1 << r.IntN(8)
			} else {
				bad = bad[:at]
			}
			if _, err := Decode(root, bad); !errors.Is(err, ErrDamaged) {
				t.Fatalf("a damaged row gives %v", err)
			}
		}
	}
}

func TestEncodeRefuses(t *testing.T) {
	commit := entry(Commit, "3kaaaaaaaaa22", []byte("c"))
	for name, entries := range map[string][]Entry{
		"nothing":       nil,
		"no commit":     {entry(Record, "3kaaaaaaaaa22", []byte("r"))},
		"commit first":  {commit, entry(Record, "3kaaaaaaaaa22", []byte("r"))},
		"a short rev":   {entry(Node, "3k", []byte("n")), commit},
		"the wrong way": {entry(Node, "3kaaaaaaaaa23", []byte("n")), commit},
		"no CID":        {{Kind: Node, Rev: "3kaaaaaaaaa22"}, commit},
	} {
		if row, err := Encode(entries, 0); err == nil {
			t.Errorf("%s: a row of %d bytes", name, len(row))
		}
	}
}
