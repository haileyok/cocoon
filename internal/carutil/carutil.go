// Package carutil reads and writes CAR v1 files with atmos.
package carutil

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/jcalabro/atmos/car"
	"github.com/jcalabro/atmos/cbor"
)

// Header returns a framed CAR v1 header, varint(len) || DAG-CBOR
// {roots, version: 1}, encoded by atmos, which refuses to write one without
// roots.
func Header(roots ...cbor.CID) ([]byte, error) {
	if len(roots) == 0 {
		return []byte("\x11\xa2eroots\x80gversion\x01"), nil
	}
	for _, r := range roots {
		if !r.Defined() {
			return nil, errors.New("car root is undefined")
		}
	}
	var buf bytes.Buffer
	if _, err := car.NewWriter(&buf, roots); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteBlock writes one block section, varint(len(cid)+len(data)) || cid ||
// data, the bytes go-car's LdWrite wrote. The CID bytes go out as stored, so
// blocks read from the database are copied through unchanged.
func WriteBlock(w io.Writer, cidBytes, data []byte) error {
	var lb [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lb[:], uint64(len(cidBytes)+len(data)))
	if _, err := w.Write(lb[:n]); err != nil {
		return err
	}
	if _, err := w.Write(cidBytes); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// Reader reads a CAR v1 stream with atmos: every block's hash is checked,
// blocks over car.MaxBlockSize are refused, and only CIDv1 SHA-256
// dag-cbor/raw CIDs are accepted.
type Reader struct {
	r     *car.Reader
	Roots []cbor.CID
}

func NewReader(r io.Reader) (*Reader, error) {
	cr, err := car.NewReader(r)
	if err != nil {
		return nil, err
	}
	return &Reader{r: cr, Roots: cr.Header().Roots}, nil
}

// Block is one CAR section: a CID and its data.
type Block struct {
	CID  cbor.CID
	Data []byte
}

// Next returns the next block, or io.EOF after the last one.
func (r *Reader) Next() (Block, error) {
	b, err := r.r.Next()
	if err != nil {
		return Block{}, err
	}
	return Block{CID: b.CID, Data: b.Data}, nil
}

// ParseBlock reads the section at the start of b, and returns its size too. It
// refuses what Reader refuses. The block's data is a part of b, not a copy.
func ParseBlock(b []byte) (Block, int, error) {
	size, n, err := cbor.ReadUvarintMinimal(b)
	if err != nil {
		return Block{}, 0, fmt.Errorf("reading a CAR section's length: %w", err)
	}
	if size == 0 || size > car.MaxBlockSize || size > uint64(len(b)-n) {
		return Block{}, 0, fmt.Errorf("a CAR section has the length %d", size)
	}
	end := n + int(size)
	c, cidLen, err := cbor.ParseCIDPrefix(b[n:end])
	if err != nil {
		return Block{}, 0, fmt.Errorf("reading a CAR block's CID: %w", err)
	}
	return Block{CID: c, Data: b[n+cidLen : end : end]}, end, nil
}
