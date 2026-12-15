// Package carutil reads and writes CAR v1 files with atmos. Blocks come back
// as go-block-format blocks while cocoon's blockstores still take them.
package carutil

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"github.com/haileyok/cocoon/internal/ipfscompat"
	blocks "github.com/ipfs/go-block-format"
	"github.com/jcalabro/atmos/car"
	"github.com/jcalabro/atmos/cbor"
)

// Header returns a framed CAR v1 header, varint(len) || DAG-CBOR
// {roots, version: 1}, encoded by atmos.
func Header(roots ...cbor.CID) ([]byte, error) {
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

// Next returns the next block, or io.EOF after the last one.
func (r *Reader) Next() (blocks.Block, error) {
	b, err := r.r.Next()
	if err != nil {
		return nil, err
	}
	return blocks.NewBlockWithCid(b.Data, ipfscompat.ToIPFS(b.CID))
}
