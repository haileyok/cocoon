package scopes

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/haileyok/cocoon/internal/lexdata"
)

// checkProofCAR runs before the CAR reader. It was written for go-car, whose
// header decoder and CidFromReader did not bound allocations by the input;
// atmos does, and the check stays as a cheap bound that allocates nothing
// from wire-supplied lengths.
func checkProofCAR(proof []byte) error {
	for section := 0; len(proof) > 0; section++ {
		size, n := binary.Uvarint(proof)
		if n <= 0 {
			return fmt.Errorf("invalid CAR section length")
		}
		proof = proof[n:]
		if size > uint64(len(proof)) {
			return io.ErrUnexpectedEOF
		}
		data := proof[:int(size)]
		proof = proof[int(size):]
		if section != 0 {
			// These are the only repository block CIDs we accept. Checking
			// before CidFromReader also prevents its 32 MiB digest allocation
			// for a seven-byte section that advertises a nonexistent digest.
			for _, want := range [...]uint64{1, 0x71 /* dag-cbor */, 0x12 /* sha2-256 */, 32} {
				value, n := binary.Uvarint(data)
				if n != 1 || value != want {
					return fmt.Errorf("invalid repository block CID prefix")
				}
				data = data[n:]
			}
			if len(data) < 32 {
				return io.ErrUnexpectedEOF
			}
			data = data[32:]
		}
		// Includes the header and every supplied block, even unknown fields
		// or blocks that will not be visited by the requested MST path.
		if err := checkProofCBOR(data); err != nil {
			return fmt.Errorf("section %d CBOR: %w", section, err)
		}
	}
	return nil
}

// checkProofCBOR is a resource preflight, not a general schema decoder. It
// reads canonical definite-length headers (readCBORHeader) and keeps a fixed
// stack of remaining items instead of decoding values or recursing.
// Count tags as nesting too: otherwise unknown tagged values could evade the
// bound. Downstream decoders still validate data types and proof semantics.
func checkProofCBOR(data []byte) error {
	r := bytes.NewReader(data)
	var remaining [lexdata.MaxCBORNestedLevels + 1]uint64
	remaining[0] = 1
	depth := 0
	for depth >= 0 {
		if remaining[depth] == 0 {
			depth--
			continue
		}
		remaining[depth]--
		major, size, err := readCBORHeader(r)
		if err != nil {
			return err
		}
		var children uint64
		switch major {
		case cborMajUnsignedInt, cborMajNegativeInt:
			continue
		case cborMajOther:
			if size != 20 && size != 21 && size != 22 {
				return fmt.Errorf("unsupported CBOR simple value")
			}
			continue
		case cborMajByteString, cborMajTextString:
			if size > uint64(r.Len()) {
				return io.ErrUnexpectedEOF
			}
			if _, err := r.Seek(int64(size), io.SeekCurrent); err != nil {
				return err
			}
			continue
		case cborMajArray, cborMajMap:
			if size > lexdata.MaxCBORContainerLen {
				return fmt.Errorf("CBOR container exceeds entry limit")
			}
			children = size
			if major == cborMajMap {
				children *= 2
			}
		case cborMajTag:
			children = 1
		default:
			return fmt.Errorf("unsupported CBOR major type")
		}
		if depth == lexdata.MaxCBORNestedLevels {
			return fmt.Errorf("CBOR nesting exceeds %d levels", lexdata.MaxCBORNestedLevels)
		}
		// Every child requires at least one byte. Check before an allocating
		// decoder can turn an impossible container length into a large slice.
		if children > uint64(r.Len()) {
			return io.ErrUnexpectedEOF
		}
		depth++
		remaining[depth] = children
	}
	if r.Len() != 0 {
		return fmt.Errorf("trailing CBOR data")
	}
	return nil
}

const (
	cborMajUnsignedInt = 0
	cborMajNegativeInt = 1
	cborMajByteString  = 2
	cborMajTextString  = 3
	cborMajArray       = 4
	cborMajMap         = 5
	cborMajTag         = 6
	cborMajOther       = 7
)

// readCBORHeader reads one CBOR item header the way cbor-gen's
// CborReadHeaderBuf did: the argument must use its shortest encoding, and
// indefinite lengths and reserved additional-information values are refused.
func readCBORHeader(r *bytes.Reader) (byte, uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, 0, err
	}
	major, low := first>>5, first&0x1f
	var n int
	switch {
	case low < 24:
		return major, uint64(low), nil
	case low == 24:
		n = 1
	case low == 25:
		n = 2
	case low == 26:
		n = 4
	case low == 27:
		n = 8
	default:
		return 0, 0, fmt.Errorf("invalid header: (%x)", first)
	}
	var buf [8]byte
	if _, err := io.ReadFull(r, buf[8-n:]); err != nil {
		return 0, 0, err
	}
	val := binary.BigEndian.Uint64(buf[:])
	// The smallest value each width may carry.
	if least := [...]uint64{1: 24, 2: 1 << 8, 4: 1 << 16, 8: 1 << 32}[n]; val < least {
		return 0, 0, fmt.Errorf("cbor input was not canonical (%d-byte argument %d)", n, val)
	}
	return major, val, nil
}
