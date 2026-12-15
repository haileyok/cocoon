package scopes

// Differential test against cbor-gen's header reader, which readCBORHeader
// replaced in the proof preflight. Delete with the rest of the comparison
// tests once cbor-gen leaves go.mod.

import (
	"bytes"
	"io"
	"math/rand"
	"testing"

	"github.com/haileyok/cocoon/internal/lexdata"
	cbg "github.com/whyrusleeping/cbor-gen"
)

// cbgCheckProofCBOR is checkProofCBOR as it was, on cbor-gen.
func cbgCheckProofCBOR(data []byte) error {
	r := bytes.NewReader(data)
	cr := cbg.NewCborReader(r)
	var remaining [lexdata.MaxCBORNestedLevels + 1]uint64
	remaining[0] = 1
	depth := 0
	for depth >= 0 {
		if remaining[depth] == 0 {
			depth--
			continue
		}
		remaining[depth]--
		major, size, err := cr.ReadHeader()
		if err != nil {
			return err
		}
		var children uint64
		switch major {
		case cbg.MajUnsignedInt, cbg.MajNegativeInt:
			continue
		case cbg.MajOther:
			if size != 20 && size != 21 && size != 22 {
				return io.ErrUnexpectedEOF
			}
			continue
		case cbg.MajByteString, cbg.MajTextString:
			if size > uint64(r.Len()) {
				return io.ErrUnexpectedEOF
			}
			if _, err := r.Seek(int64(size), io.SeekCurrent); err != nil {
				return err
			}
			continue
		case cbg.MajArray, cbg.MajMap:
			if size > lexdata.MaxCBORContainerLen {
				return io.ErrUnexpectedEOF
			}
			children = size
			if major == cbg.MajMap {
				children *= 2
			}
		case cbg.MajTag:
			children = 1
		}
		if depth == lexdata.MaxCBORNestedLevels {
			return io.ErrUnexpectedEOF
		}
		if children > uint64(r.Len()) {
			return io.ErrUnexpectedEOF
		}
		depth++
		remaining[depth] = children
	}
	if r.Len() != 0 {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func TestReadCBORHeaderMatchesCborGen(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	accepted, rejected := 0, 0
	check := func(b []byte) {
		ir := bytes.NewReader(b)
		cr := bytes.NewReader(b)
		imaj, ival, ierr := cbg.NewCborReader(ir).ReadHeader()
		cmaj, cval, cerr := readCBORHeader(cr)
		if (ierr == nil) != (cerr == nil) || (ierr == nil && (imaj != cmaj || ival != cval || ir.Len() != cr.Len())) {
			t.Fatalf("% x: cbor-gen %d/%d/%v (%d left), cocoon %d/%d/%v (%d left)", b, imaj, ival, ierr, ir.Len(), cmaj, cval, cerr, cr.Len())
		}
		if ierr == nil {
			accepted++
		} else {
			rejected++
		}
	}
	// Every initial byte with every argument length, plus boundary values.
	for first := 0; first < 256; first++ {
		for n := 0; n <= 9; n++ {
			b := make([]byte, 1+n)
			b[0] = byte(first)
			check(b)
			for i := 1; i < len(b); i++ {
				b[i] = 0xff
			}
			check(b)
			if n > 0 {
				b[1] = 0
				check(b)
				b[1] = 1
				check(b)
			}
		}
	}
	for i := 0; i < 200000; i++ {
		b := make([]byte, rng.Intn(10))
		rng.Read(b)
		if len(b) > 1 && rng.Intn(2) == 0 {
			b[1] = 0 // small arguments, near the canonical boundaries
		}
		check(b)
	}
	t.Logf("headers: %d accepted, %d rejected by both", accepted, rejected)
}

// The whole preflight, on random CBOR-shaped input: same accept/reject.
func TestCheckProofCBORMatchesCborGen(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	accepted := 0
	for i := 0; i < 200000; i++ {
		b := make([]byte, rng.Intn(24))
		for j := range b {
			// Mostly small headers so values nest and terminate.
			if rng.Intn(3) == 0 {
				b[j] = byte(rng.Intn(256))
			} else {
				b[j] = byte(rng.Intn(8))<<5 | byte(rng.Intn(4))
			}
		}
		ierr, cerr := cbgCheckProofCBOR(b), checkProofCBOR(b)
		if (ierr == nil) != (cerr == nil) {
			t.Fatalf("% x: cbor-gen %v, cocoon %v", b, ierr, cerr)
		}
		if cerr == nil {
			accepted++
		}
	}
	t.Logf("%d of 200000 inputs accepted by both", accepted)
	if accepted < 1000 {
		t.Fatal("too few accepted inputs")
	}
}
