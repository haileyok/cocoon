// Package carutil reads and writes CAR v1 files with atmos while the rest of
// cocoon still uses go-cid and go-block-format.
package carutil

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos/car"
	"github.com/jcalabro/atmos/cbor"
)

// Header returns a framed CAR v1 header, varint(len) || DAG-CBOR
// {roots, version: 1}, encoded by atmos. Roots must be CIDv1 SHA-256
// dag-cbor or raw.
func Header(roots ...cid.Cid) ([]byte, error) {
	ar := make([]cbor.CID, len(roots))
	for i, r := range roots {
		c, err := cbor.ParseCIDBytes(r.Bytes())
		if err != nil {
			return nil, fmt.Errorf("car root %s: %w", r, err)
		}
		ar[i] = c
	}
	var buf bytes.Buffer
	if _, err := car.NewWriter(&buf, ar); err != nil {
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
	Roots []cid.Cid
}

func NewReader(r io.Reader) (*Reader, error) {
	cr, err := car.NewReader(r)
	if err != nil {
		return nil, err
	}
	h := cr.Header()
	roots := make([]cid.Cid, len(h.Roots))
	for i, c := range h.Roots {
		if roots[i], err = cid.Cast(c.Bytes()); err != nil {
			return nil, err
		}
	}
	return &Reader{r: cr, Roots: roots}, nil
}

// Next returns the next block, or io.EOF after the last one.
func (r *Reader) Next() (blocks.Block, error) {
	b, err := r.r.Next()
	if err != nil {
		return nil, err
	}
	c, err := cid.Cast(b.CID.Bytes())
	if err != nil {
		return nil, err
	}
	return blocks.NewBlockWithCid(b.Data, c)
}
