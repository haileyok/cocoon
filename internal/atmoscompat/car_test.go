package atmoscompat

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/bluesky-social/indigo/carstore"
	"github.com/ipfs/go-cid"
	cbor "github.com/ipfs/go-ipld-cbor"
	"github.com/ipld/go-car"
	"github.com/multiformats/go-multihash"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/ipfscompat"
	acbor "github.com/jcalabro/atmos/cbor"
)

type carBlock struct {
	c    cid.Cid
	data []byte
}

// oldCAR writes a CAR the way cocoon did before Step 3.
func oldCAR(t *testing.T, roots []cid.Cid, blks []carBlock) []byte {
	t.Helper()
	var buf bytes.Buffer
	hb, err := cbor.DumpObject(&car.CarHeader{Roots: roots, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := carstore.LdWrite(&buf, hb); err != nil {
		t.Fatal(err)
	}
	for _, b := range blks {
		if _, err := carstore.LdWrite(&buf, b.c.Bytes(), b.data); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func newCAR(t *testing.T, roots []cid.Cid, blks []carBlock) []byte {
	t.Helper()
	ar := make([]acbor.CID, len(roots))
	for i, r := range roots {
		var err error
		if ar[i], err = ipfscompat.FromIPFS(r); err != nil {
			t.Fatal(err)
		}
	}
	hb, err := carutil.Header(ar...)
	if err != nil {
		t.Fatal(err)
	}
	buf := bytes.NewBuffer(hb)
	for _, b := range blks {
		if err := carutil.WriteBlock(buf, b.c.Bytes(), b.data); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func randBlocks(r *rand.Rand, n int) []carBlock {
	out := make([]carBlock, n)
	for i := range out {
		d := make([]byte, r.IntN(300))
		for j := range d {
			d[j] = byte(r.IntN(256))
		}
		if r.IntN(2) == 0 {
			out[i] = carBlock{rawCID(d), d}
		} else {
			out[i] = carBlock{dagCID(d), d}
		}
	}
	return out
}

// TestCARWriterParity: carutil writes the bytes cocoon's go-car code did,
// for every root count and block mix, including blocks whose CIDs atmos
// itself cannot represent (they are copied through unchanged).
func TestCARWriterParity(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	v0, _ := cid.Decode("QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG")
	b3, _ := cid.Prefix{Version: 1, Codec: cid.DagCBOR, MhType: multihash.BLAKE3, MhLength: 32}.Sum([]byte("x"))
	for i := range trials(2000, testing.Short()) {
		blks := randBlocks(r, r.IntN(8))
		roots := []cid.Cid{dagCID([]byte(fmt.Sprint(i)))}
		for range r.IntN(3) {
			roots = append(roots, rawCID([]byte(fmt.Sprint(r.Int()))))
		}
		if i%50 == 0 {
			blks = append(blks, carBlock{v0, []byte("legacy")}, carBlock{b3, []byte("x")})
		}
		o, n := oldCAR(t, roots, blks), newCAR(t, roots, blks)
		if !bytes.Equal(o, n) {
			t.Fatalf("CAR bytes differ\n old=%x\n new=%x", o, n)
		}
	}
	// A big block: the varint length must match past 1 and 2 bytes.
	big := bytes.Repeat([]byte{7}, 3<<20)
	blks := []carBlock{{rawCID(big), big}}
	roots := []cid.Cid{dagCID([]byte("r"))}
	if !bytes.Equal(oldCAR(t, roots, blks), newCAR(t, roots, blks)) {
		t.Fatal("CAR bytes differ for a 3 MiB block")
	}
}

type readResult struct {
	roots  []cid.Cid
	blocks []carBlock
}

func readOld(in []byte) (readResult, error) {
	cr, err := car.NewCarReader(bytes.NewReader(in))
	if err != nil {
		return readResult{}, err
	}
	res := readResult{roots: cr.Header.Roots}
	for {
		b, err := cr.Next()
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		if err != nil {
			return readResult{}, err
		}
		res.blocks = append(res.blocks, carBlock{b.Cid(), b.RawData()})
	}
}

func readNew(in []byte) (readResult, error) {
	cr, err := carutil.NewReader(bytes.NewReader(in))
	if err != nil {
		return readResult{}, err
	}
	res := readResult{roots: ipfscompat.ToIPFSAll(cr.Roots)}
	for {
		b, err := cr.Next()
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		if err != nil {
			return readResult{}, err
		}
		res.blocks = append(res.blocks, carBlock{ipfscompat.ToIPFS(b.CID), b.Data})
	}
}

func sameRead(a, b readResult) bool {
	if len(a.roots) != len(b.roots) || len(a.blocks) != len(b.blocks) {
		return false
	}
	for i := range a.roots {
		if !a.roots[i].Equals(b.roots[i]) {
			return false
		}
	}
	for i := range a.blocks {
		if !a.blocks[i].c.Equals(b.blocks[i].c) || !bytes.Equal(a.blocks[i].data, b.blocks[i].data) {
			return false
		}
	}
	return true
}

// carRefusalAllowed lists why the atmos reader may refuse a CAR go-car read:
// a block whose bytes do not hash to its CID, a block over 1 MiB, a CID that
// is not CIDv1 SHA-256 dag-cbor/raw, no roots, or a header that is not
// exactly {roots, version: 1} in canonical form.
func carRefusalAllowed(in []byte, old readResult) string {
	if len(old.roots) == 0 {
		return "no roots"
	}
	for _, c := range old.roots {
		if !supported(c) {
			return "exotic root"
		}
	}
	for _, b := range old.blocks {
		if !supported(b.c) {
			return "exotic block CID"
		}
		if len(b.c.Bytes())+len(b.data) > 1<<20 {
			return "block over 1 MiB"
		}
		got, err := b.c.Prefix().Sum(b.data)
		if err != nil || !got.Equals(b.c) {
			return "hash mismatch"
		}
	}
	// Same blocks re-written canonically: if that differs, the header (or a
	// varint) was non-canonical.
	var buf bytes.Buffer
	hb, _ := cbor.DumpObject(&car.CarHeader{Roots: old.roots, Version: 1})
	carstore.LdWrite(&buf, hb)
	for _, b := range old.blocks {
		carstore.LdWrite(&buf, b.c.Bytes(), b.data)
	}
	if !bytes.Equal(buf.Bytes(), in) {
		return "non-canonical header or framing"
	}
	return ""
}

func supported(c cid.Cid) bool {
	p := c.Prefix()
	return p.Version == 1 && p.MhType == multihash.SHA2_256 && p.MhLength == 32 && (p.Codec == cid.DagCBOR || p.Codec == cid.Raw)
}

// TestCARReaderParity mutates valid CARs and compares the atmos reader with
// go-car. The atmos reader never accepts a CAR go-car refuses, reads the same
// roots and blocks whenever both accept, and refuses only for the reasons in
// carRefusalAllowed.
func TestCARReaderParity(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	reasons := map[string]int{}
	var both int
	for i := range trials(30000, testing.Short()) {
		blks := randBlocks(r, r.IntN(5)+1)
		roots := []cid.Cid{dagCID([]byte(fmt.Sprint(i)))}
		in := oldCAR(t, roots, blks)
		for range r.IntN(3) {
			switch k := r.IntN(4); {
			case k == 0:
				in[r.IntN(len(in))] = byte(r.IntN(256))
			case k == 1:
				in[r.IntN(len(in))] ^= 1 << r.IntN(8)
			case k == 2:
				p := r.IntN(len(in) + 1)
				in = append(in[:p], append([]byte{byte(r.IntN(256))}, in[p:]...)...)
			default:
				p := r.IntN(len(in))
				in = append(in[:p], in[p+1:]...)
			}
		}
		o, oerr := readOld(in)
		n, nerr := readNew(in)
		switch {
		case oerr == nil && nerr == nil:
			both++
			if !sameRead(o, n) {
				t.Fatalf("readers disagree on %x", in)
			}
		case nerr == nil:
			t.Fatalf("atmos reader accepts a CAR go-car refuses: %x (%v)", in, oerr)
		case oerr == nil:
			why := carRefusalAllowed(in, o)
			if why == "" {
				t.Fatalf("atmos reader refuses a canonical CAR go-car reads: %x: %v", in, nerr)
			}
			reasons[why]++
		}
	}
	t.Logf("both accept %d; atmos-only refusals %v", both, reasons)
	if both < 1000 || len(reasons) == 0 {
		t.Fatalf("corpus too thin: both=%d reasons=%v", both, reasons)
	}
}

// TestCARReaderPinnedCases pins each refusal on its own.
func TestCARReaderPinnedCases(t *testing.T) {
	root := dagCID([]byte("root"))
	good := []byte("hello")
	v0, _ := cid.Decode("QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG")
	big := bytes.Repeat([]byte{1}, 1<<20)
	cases := []struct {
		name     string
		in       []byte
		old, new bool
	}{
		{"valid", oldCAR(t, []cid.Cid{root}, []carBlock{{rawCID(good), good}}), true, true},
		{"hash-mismatch", oldCAR(t, []cid.Cid{root}, []carBlock{{rawCID(good), []byte("hellO")}}), false, false},
		{"no-roots", oldCAR(t, []cid.Cid{}, nil), false, false},
		{"cidv0-block", oldCAR(t, []cid.Cid{root}, []carBlock{{v0, []byte("x")}}), false, false},
		// Known difference: atmos refuses blocks over 1 MiB (cid+data).
		{"block-over-1mib", oldCAR(t, []cid.Cid{root}, []carBlock{{rawCID(big), big}}), true, false},
		{"truncated", oldCAR(t, []cid.Cid{root}, []carBlock{{rawCID(good), good}})[:40], false, false},
	}
	for _, tc := range cases {
		_, oerr := readOld(tc.in)
		_, nerr := readNew(tc.in)
		if (oerr == nil) != tc.old || (nerr == nil) != tc.new {
			t.Errorf("%s: go-car accept=%v (want %v, %v); atmos accept=%v (want %v, %v)", tc.name, oerr == nil, tc.old, oerr, nerr == nil, tc.new, nerr)
		}
	}
}
