package recentblocks

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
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
		if n > 3 { // a tree node and a record
			twice := entries[r.IntN(n)]
			twice.Kind, twice.Rev = Node, entries[n-1].Rev
			entries = append(entries, twice)
		}
		commit := entry(Commit, "3kaaaaaaaa999", []byte{0xa5, byte(n)})
		entries = append(entries, commit)
		root := commit.CID.Bytes()
		want := Row{After: []string{"", "2222222222222", "3kaaaaaaaa999", "zzzzzzzzzzzzz"}[r.IntN(4)], Entries: entries}
		size := r.IntN(2 * Size(entries))
		row, err := Encode(want, size)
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
		if err != nil || Check(got.Entries) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%d blocks: other ones, %v", n, err)
		}
		if _, err := Decode(entry(Commit, "", []byte("another")).CID.Bytes(), row); !errors.Is(err, ErrDamaged) {
			t.Fatalf("a row of another head: %v", err)
		}
		raw, err := Blocks(root, row)
		if err != nil || len(raw) != len(entries) {
			t.Fatalf("%d of %d raw entries, %v", len(raw), len(entries), err)
		}
		for i, e := range entries {
			if !reflect.DeepEqual(raw[i], Raw{[]byte(e.Rev), e.CID.Bytes(), e.Data}) {
				t.Fatalf("raw entry %d is %+v, want %+v", i, raw[i], e)
			}
		}
		for i := range entries {
			for _, since := range []string{entries[i].Rev, entries[i].Rev[:12], "", "zzzzzzzzzzzzz"} {
				sent, err := Since(root, row, since)
				if err != nil || got.HasSince(since) != (len(sent) > 0) {
					t.Fatalf("since %q in a row after %q: %d blocks, %v", since, want.After, len(sent), err)
				}
				var newer []Sent
				seen := map[cbor.CID]bool{}
				for j := len(entries) - 1; j >= 0 && got.HasSince(since); j-- {
					if e := entries[j]; (e.Rev > since || e.Kind == Commit) && !seen[e.CID] {
						seen[e.CID] = true
						newer = append(newer, Sent{e.CID.Bytes(), e.Data})
					}
				}
				if !reflect.DeepEqual(sent, newer) {
					t.Fatalf("since %q in a row after %q: %d blocks, want %d, or others", since, want.After, len(sent), len(newer))
				}
			}
		}
		used := Size(entries)
		for range 200 {
			bad := bytes.Clone(row)
			at := r.IntN(used)
			if at == 0 {
				continue // see TestVersions
			}
			if r.IntN(2) == 0 {
				bad[at] ^= 1 << r.IntN(8)
			} else {
				bad = bad[:at]
			}
			if _, err := Decode(root, bad); !errors.Is(err, ErrDamaged) {
				t.Fatalf("a damaged row gives %v", err)
			}
			if _, err := Blocks(root, bad); !errors.Is(err, ErrDamaged) {
				t.Fatalf("a damaged row gives %v for its raw entries", err)
			}
			if _, err := Since(root, bad, "zzzzzzzzzzzzz"); !errors.Is(err, ErrDamaged) {
				t.Fatalf("a damaged row gives %v for since", err)
			}
		}
	}
}

// Version 1 of the format, byte for byte. Databases have it, so it can't change any more.
func TestFormat(t *testing.T) {
	record, commit := entry(Record, "3kaaaaaaaaa22", []byte{0xa1}), entry(Commit, "3kaaaaaaaaa23", []byte{0xa5, 1})
	row := Row{After: "3kaaaaaaaaa21", Entries: []Entry{record, commit}}
	want := "01" + "03953683" + hex.EncodeToString([]byte("3kaaaaaaaaa21")) + "0002" +
		"72" + hex.EncodeToString([]byte("3kaaaaaaaaa22")) + hex.EncodeToString(record.CID.Bytes()) + "00000001" + "a1" +
		"63" + hex.EncodeToString([]byte("3kaaaaaaaaa23")) + hex.EncodeToString(commit.CID.Bytes()) + "00000002" + "a501" +
		"000000"
	data, err := Encode(row, Size(row.Entries)+3)
	if err != nil || hex.EncodeToString(data) != want {
		t.Fatalf("%x, %v\nwant %s", data, err, want)
	}
	got, err := Decode(commit.CID.Bytes(), data)
	if err != nil || !reflect.DeepEqual(got, row) {
		t.Fatal(got, err)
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
		if row, err := Encode(Row{Entries: entries}, 0); err == nil {
			t.Errorf("%s: a row of %d bytes", name, len(row))
		}
	}
	for _, after := range []string{"3k", "3kaaaaaaaaa22x", string(make([]byte, RevSize))} {
		if row, err := Encode(Row{After: after, Entries: []Entry{commit}}, 0); err == nil {
			t.Errorf("after %q: a row of %d bytes", after, len(row))
		}
	}
}

func TestHasSince(t *testing.T) {
	const rev = "3kaaaaaaaaa22"
	for _, c := range []struct {
		after, since string
		want         bool
	}{
		{rev, "", false}, {rev, "3kaaaaaaaaa2z", true}, {rev, rev, true}, {rev, "3kaaaaaaaaa21", false}, {rev, "3kaaaaaaaaa2", false},
		{"", "", false}, {"", rev, false}, {"", "zzzzzzzzzzzzz", false},
	} {
		if got := (Row{After: c.after}).HasSince(c.since); got != c.want {
			t.Errorf("after %q, since %q: %v", c.after, c.since, got)
		}
	}
}

// A row of a later version is neither read nor taken for a damaged one, whose repo gets a
// new commit without it.
func TestVersions(t *testing.T) {
	commit := entry(Commit, "3kaaaaaaaaa22", []byte{0xa5, 1})
	root := commit.CID.Bytes()
	row, err := Encode(Row{After: "3kaaaaaaaaa21", Entries: []Entry{commit}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !IsRow(row) || IsRow(commit.Data) || IsRow(nil) {
		t.Fatal("a row isn't told from a commit")
	}
	for v := range 256 {
		if v == Version {
			continue
		}
		// Only the byte.
		row[0] = byte(v)
		if _, err := Decode(root, row); !errors.Is(err, ErrDamaged) || errors.Is(err, ErrVersion) {
			t.Fatalf("a row with %d for its version: %v", v, err)
		}
		// The same bytes as a later version would write them.
		later := bytes.Clone(row)
		sum := crc32.Update(crc32.Checksum(later[:1], castagnoli), castagnoli, later[5:])
		binary.BigEndian.PutUint32(later[1:], sum)
		for _, later := range [][]byte{later, later[:1], append(later[:20:20], "something else"...)} {
			want, other := ErrVersion, ErrDamaged
			if v == 0 || v >= maxVersion { // no version ever has that
				want, other = other, want
			}
			if _, err := Decode(root, later); !errors.Is(err, want) || errors.Is(err, other) {
				t.Fatalf("a row of version %d: %v", v, err)
			}
		}
	}
	if _, err := Decode(root, nil); !errors.Is(err, ErrDamaged) {
		t.Fatal(err)
	}
}

// A block of a kind that this version doesn't know makes the row a later one's, wherever it
// is. So does a commit that isn't the last block.
func TestKindOfALaterVersion(t *testing.T) {
	c := cbor.ComputeCID(cbor.CodecDagCBOR, []byte("a"))
	entry := func(kind byte) Entry { return Entry{Kind: kind, Rev: "3kaaaaaaaaa2a", CID: c, Data: []byte("a")} }
	for kind := range 256 {
		for at := range 3 {
			row, err := Encode(Row{Entries: []Entry{entry(Record), entry(Node), entry(Commit)}}, 0)
			if err != nil {
				t.Fatal(err)
			}
			place := headSize + at*(entrySize+1)
			known := kind == Record || kind == Node || kind == Commit
			fits := known && (kind == Commit) == (at == 2)
			row[place] = byte(kind)
			if _, err := Decode(c.Bytes(), row); (err == nil) != (fits && []int{Record, Node, Commit}[at] == kind) || err != nil && !errors.Is(err, ErrDamaged) {
				t.Fatalf("kind %d at %d without its sum: %v", kind, at, err)
			}
			binary.BigEndian.PutUint32(row[1:], checksum(row[5:]))
			want := ErrVersion
			if known && at == 2 && kind != Commit {
				want = ErrDamaged // no commit
			}
			if fits {
				want = nil
			}
			got, err := Decode(c.Bytes(), row)
			if !errors.Is(err, want) || want == ErrVersion && errors.Is(err, ErrDamaged) {
				t.Fatalf("kind %d at %d: %v, want %v", kind, at, err, want)
			}
			if sent, err := Since(c.Bytes(), row, "3kaaaaaaaaa22"); !errors.Is(err, want) || err != nil && len(sent) > 0 {
				t.Fatalf("kind %d at %d: getRepo sends %d blocks, %v", kind, at, len(sent), err)
			}
			if !fits {
				got.Entries = []Entry{entry(Record), entry(Node), entry(Commit)}
				got.Entries[at].Kind = byte(kind)
				if _, err := Encode(got, 0); err == nil {
					t.Fatalf("kind %d at %d can be written", kind, at)
				}
			}
		}
	}
}
