// Package recording_blockstore wraps an atmos mst.BlockStore and records
// every block put through it, so a commit can persist and publish exactly
// the blocks it wrote.
package recording_blockstore

import (
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
)

// Block is one recorded block.
type Block = carutil.Block

type RecordingBlockstore struct {
	base mst.BlockStore

	inserts map[cbor.CID]int // index into order
	order   []Block

	// known holds blocks already in hand, read before base. Blocks are
	// content-addressed, so a block found here is the block base holds.
	known map[cbor.CID][]byte
}

func New(base mst.BlockStore) *RecordingBlockstore {
	return &RecordingBlockstore{base: base, inserts: map[cbor.CID]int{}}
}

func (bs *RecordingBlockstore) GetBlock(c cbor.CID) ([]byte, error) {
	if b, ok := bs.known[c]; ok {
		return b, nil
	}
	return bs.base.GetBlock(c)
}

// ReadThrough has GetBlock answer from blocks before asking base. Callers
// must not modify blocks or the byte slices in it afterwards.
func (bs *RecordingBlockstore) ReadThrough(blocks map[cbor.CID][]byte) {
	bs.known = blocks
}

func (bs *RecordingBlockstore) PutBlock(c cbor.CID, data []byte) error {
	if err := bs.base.PutBlock(c, data); err != nil {
		return err
	}
	if i, ok := bs.inserts[c]; ok {
		bs.order[i].Data = data
		return nil
	}
	bs.inserts[c] = len(bs.order)
	bs.order = append(bs.order, Block{CID: c, Data: data})
	return nil
}

// GetWriteLog returns the blocks put, each once, in the order first put.
func (bs *RecordingBlockstore) GetWriteLog() []Block {
	return bs.order
}

// Wrote reports whether c was put through this store.
func (bs *RecordingBlockstore) Wrote(c cbor.CID) bool {
	_, ok := bs.inserts[c]
	return ok
}
