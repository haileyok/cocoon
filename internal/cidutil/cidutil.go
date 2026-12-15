// Package cidutil parses CIDs into atmos cbor.CID values while keeping the
// accept/reject decisions of go-cid, which cocoon used before.
//
// atmos represents only the CIDs atproto uses: CIDv1, SHA-256 with a 32-byte
// digest, dag-cbor or raw codec. go-cid also accepted CIDv0, any codec, any
// multihash and any multibase. These functions accept exactly the strings
// and bytes go-cid accepted. A CID go-cid accepted that atmos cannot represent
// comes back as an *UnsupportedError, so callers can keep their old outcome
// (usually "not found", since cocoon never stores such a CID) instead of
// turning it into an invalid-input error.
package cidutil

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jcalabro/atmos/cbor"
	mbase "github.com/multiformats/go-multibase"
	mh "github.com/multiformats/go-multihash"
	"github.com/multiformats/go-varint"
)

// UnsupportedError reports a well-formed CID that atmos cannot represent.
type UnsupportedError struct {
	Version  uint64
	Codec    uint64
	HashCode uint64
	HashLen  int
	// Raw is the binary CID (for CIDv0, the bare multihash).
	Raw []byte
}

// String is the CID's text form as go-cid printed it: base58btc for CIDv0,
// base32 lower for CIDv1.
func (e *UnsupportedError) String() string {
	if e.Version == 0 {
		return mh.Multihash(e.Raw).B58String()
	}
	s, err := mbase.Encode(mbase.Base32, e.Raw)
	if err != nil {
		return ""
	}
	return s
}

func (e *UnsupportedError) Error() string {
	return fmt.Sprintf("unsupported CID (version %d, codec 0x%x, hash 0x%x/%d): only CIDv1 sha2-256 dag-cbor or raw is supported", e.Version, e.Codec, e.HashCode, e.HashLen)
}

// IsUnsupported reports whether err is, or wraps, an *UnsupportedError.
func IsUnsupported(err error) bool {
	var u *UnsupportedError
	return errors.As(err, &u)
}

// Decode parses a CID string, accepting what go-cid's cid.Decode accepted.
func Decode(s string) (cbor.CID, error) {
	if len(s) < 2 {
		return cbor.CID{}, errors.New("cid too short")
	}
	if len(s) == 46 && s[:2] == "Qm" {
		h, err := mh.FromB58String(s)
		if err != nil {
			return cbor.CID{}, fmt.Errorf("invalid cid: %w", err)
		}
		dec, err := mh.Decode(h)
		if err != nil {
			return cbor.CID{}, fmt.Errorf("invalid cid: %w", err)
		}
		if dec.Code != mh.SHA2_256 || dec.Length != 32 {
			return cbor.CID{}, fmt.Errorf("invalid cid: invalid hash for cidv0 %d-%d", dec.Code, dec.Length)
		}
		return cbor.CID{}, &UnsupportedError{Version: 0, Codec: 0x70, HashCode: dec.Code, HashLen: dec.Length, Raw: []byte(h)}
	}
	if s[0] == 'b' {
		// The canonical form: skip the multibase round trip.
		if c, err := cbor.ParseCIDString(s); err == nil {
			return c, nil
		}
	}
	_, data, err := mbase.Decode(s)
	if err != nil {
		return cbor.CID{}, fmt.Errorf("invalid cid: %w", err)
	}
	return Cast(data)
}

// Parse accepts what go-cid's cid.Parse accepted for a string, including its
// "/ipfs/" path handling.
func Parse(s string) (cbor.CID, error) {
	if strings.Contains(s, "/ipfs/") {
		return Decode(strings.Split(s, "/ipfs/")[1])
	}
	return Decode(s)
}

// Cast parses binary CID bytes, accepting what go-cid's cid.Cast accepted.
func Cast(data []byte) (cbor.CID, error) {
	if len(data) == 36 {
		if c, err := cbor.ParseCIDBytes(data); err == nil {
			return c, nil
		}
	}
	// CIDv0: a bare sha2-256 multihash.
	if len(data) > 2 && data[0] == mh.SHA2_256 && data[1] == 32 {
		if len(data) < 34 {
			return cbor.CID{}, errors.New("invalid cid: not enough bytes for cid v0")
		}
		if _, err := mh.Cast(data[:34]); err != nil {
			return cbor.CID{}, fmt.Errorf("invalid cid: %w", err)
		}
		if len(data) != 34 {
			return cbor.CID{}, errors.New("invalid cid: trailing bytes in data buffer passed to cid Cast")
		}
		return cbor.CID{}, &UnsupportedError{Version: 0, Codec: 0x70, HashCode: mh.SHA2_256, HashLen: 32, Raw: append([]byte(nil), data...)}
	}
	vers, n, err := varint.FromUvarint(data)
	if err != nil {
		return cbor.CID{}, fmt.Errorf("invalid cid: %w", err)
	}
	if vers != 1 {
		return cbor.CID{}, fmt.Errorf("invalid cid: expected 1 as the cid version number, got: %d", vers)
	}
	codec, cn, err := varint.FromUvarint(data[n:])
	if err != nil {
		return cbor.CID{}, fmt.Errorf("invalid cid: %w", err)
	}
	mhn, h, err := mh.MHFromBytes(data[n+cn:])
	if err != nil {
		return cbor.CID{}, fmt.Errorf("invalid cid: %w", err)
	}
	if n+cn+mhn != len(data) {
		return cbor.CID{}, errors.New("invalid cid: trailing bytes in data buffer passed to cid Cast")
	}
	u := &UnsupportedError{Version: 1, Codec: codec, Raw: append([]byte(nil), data...)}
	if dec, err := mh.Decode(h); err == nil {
		u.HashCode, u.HashLen = dec.Code, dec.Length
	}
	// Well-formed. atmos takes it only in its exact 36-byte form, which the
	// fast path above already tried, so anything left is unsupported.
	return cbor.CID{}, u
}

// FromSHA256 builds the CIDv1 for a SHA-256 digest already computed (a
// streamed upload, for example). codec must be cbor.CodecRaw or
// cbor.CodecDagCBOR.
func FromSHA256(codec uint64, sum []byte) (cbor.CID, error) {
	if len(sum) != 32 {
		return cbor.CID{}, fmt.Errorf("sha2-256 digest must be 32 bytes, got %d", len(sum))
	}
	if codec != cbor.CodecRaw && codec != cbor.CodecDagCBOR {
		return cbor.CID{}, fmt.Errorf("unsupported codec 0x%x", codec)
	}
	b := make([]byte, 0, 36)
	b = append(b, 0x01, byte(codec), mh.SHA2_256, 32)
	return cbor.ParseCIDBytes(append(b, sum...))
}
