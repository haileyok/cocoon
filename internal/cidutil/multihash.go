// Portions copied from go-multihash v0.2.3 (MIT); see third_party/go-multihash/LICENSE.

package cidutil

import (
	"errors"
	"fmt"
	"math"

	b58 "github.com/mr-tron/base58/base58"
	"github.com/multiformats/go-varint"
)

// The multihash parsing go-cid did through go-multihash v0.2.3, copied so the
// cocoon binary does not link go-multihash and its hash registry (blake2,
// blake3, sha3, murmur3). Errors carry go-multihash's text. The parity tests
// in compat/atmoscompat compare these against go-multihash.

const sha2_256 = 0x12

var (
	errMHTooShort        = errors.New("multihash too short. must be >= 2 bytes")
	errMHInvalid         = errors.New("input isn't valid multihash")
	errVarintBufferShort = errors.New("uvarint: buffer too small")
	errVarintTooLong     = errors.New("uvarint: varint too big (max 64bit)")
)

// decodedMultihash is go-multihash's DecodedMultihash without the name.
type decodedMultihash struct {
	Code   uint64
	Length int
}

func mhUvarint(buf []byte) (uint64, []byte, error) {
	n, c, err := varint.FromUvarint(buf)
	if err != nil {
		return n, buf, err
	}
	if c == 0 {
		return n, buf, errVarintBufferShort
	} else if c < 0 {
		return n, buf[-c:], errVarintTooLong
	}
	return n, buf[c:], nil
}

// mhRead is go-multihash's readMultihashFromBuf.
func mhRead(buf []byte) (int, uint64, []byte, error) {
	initBufLength := len(buf)
	if initBufLength < 2 {
		return 0, 0, nil, errMHTooShort
	}
	var err error
	var code, length uint64
	if code, buf, err = mhUvarint(buf); err != nil {
		return 0, 0, nil, err
	}
	if length, buf, err = mhUvarint(buf); err != nil {
		return 0, 0, nil, err
	}
	if length > math.MaxInt32 {
		return 0, 0, nil, errors.New("digest too long, supporting only <= 2^31-1")
	}
	if int(length) > len(buf) {
		return 0, 0, nil, errors.New("length greater than remaining number of bytes in buffer")
	}
	rlen := (initBufLength - len(buf)) + int(length)
	return rlen, code, buf[:length], nil
}

// mhDecode is go-multihash's Decode.
func mhDecode(buf []byte) (decodedMultihash, error) {
	rlen, code, dig, err := mhRead(buf)
	if err != nil {
		return decodedMultihash{}, err
	}
	dm := decodedMultihash{Code: code, Length: len(dig)}
	if len(buf) != rlen {
		return dm, fmt.Errorf("multihash length inconsistent: expected %d; got %d", dm.Length, rlen)
	}
	return dm, nil
}

// mhFromBytes is go-multihash's MHFromBytes.
func mhFromBytes(buf []byte) (int, []byte, error) {
	nr, _, _, err := mhRead(buf)
	if err != nil {
		return 0, nil, err
	}
	return nr, buf[:nr], nil
}

// mhFromB58String is go-multihash's FromB58String.
func mhFromB58String(s string) ([]byte, error) {
	b, err := b58.Decode(s)
	if err != nil {
		return nil, errMHInvalid
	}
	if _, err := mhDecode(b); err != nil {
		return nil, err
	}
	return b, nil
}
