// Package recentblocks is the format of models.RecentBlocks: the one row that can hold
// the blocks which an account's last commits wrote.
//
// It is a byte for the version, the CRC-32C of what follows in four, the number of blocks
// in two, and then for each block, the one with the oldest rev first: a byte for what it
// is, its rev, its CID, the length of its bytes in four, and the bytes. The repo's commit
// is the last one. Zeros may follow, which the CRC doesn't cover. Numbers are big-endian.
package recentblocks

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"

	"github.com/jcalabro/atmos/cbor"
)

// What a block is.
const (
	Record = 'r'
	Node   = 'n'
	Commit = 'c'
)

// Version is the first byte. No DAG-CBOR map begins with it, so a commit's block can be
// told from a row.
const Version = 1

// Entry is a block of the account's repo, with the rev of the commit that wrote it last.
type Entry struct {
	Kind byte
	Rev  string
	CID  cbor.CID
	Data []byte
}

const (
	headSize  = 1 + 4 + 2
	revSize   = 13
	cidSize   = 36
	entrySize = 1 + revSize + cidSize + 4 // without its data

	// OldestRev is where the rev of the oldest block is, for SQL: from 1 on.
	OldestRev = headSize + 1 + 1
	RevSize   = revSize
)

// Current is the SQL condition for a row of recent_blocks to be of the repo's head.
const Current = "recent_blocks.root = (SELECT root FROM repos WHERE repos.did = recent_blocks.did)"

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// ErrDamaged means that a row can't be what was written.
var ErrDamaged = errors.New("the row of the account's recent blocks is damaged")

// Decode returns the blocks of a row whose commit is root. They point into data.
func Decode(root, data []byte) ([]Entry, error) {
	if len(data) < headSize || data[0] != Version {
		return nil, ErrDamaged
	}
	sum, n := binary.BigEndian.Uint32(data[1:]), int(binary.BigEndian.Uint16(data[5:]))
	summed := data[5:]
	data = data[headSize:]
	entries := make([]Entry, 0, n)
	for range n {
		if len(data) < entrySize {
			return nil, ErrDamaged
		}
		e := Entry{Kind: data[0], Rev: string(data[1 : 1+revSize])}
		c, err := cbor.ParseCIDBytes(data[1+revSize : 1+revSize+cidSize])
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrDamaged, err)
		}
		size := binary.BigEndian.Uint32(data[entrySize-4:])
		data = data[entrySize:]
		if uint64(size) > uint64(len(data)) {
			return nil, ErrDamaged
		}
		e.CID, e.Data, data = c, data[:size:size], data[size:]
		entries = append(entries, e)
	}
	if crc32.Checksum(summed[:len(summed)-len(data)], castagnoli) != sum {
		return nil, ErrDamaged
	}
	if n == 0 || entries[n-1].Kind != Commit || string(entries[n-1].CID.Bytes()) != string(root) {
		return nil, ErrDamaged
	}
	return entries, nil
}

// Check compares each block with its CID.
func Check(entries []Entry) error {
	for _, e := range entries {
		if e.CID != cbor.ComputeCID(e.CID.Codec(), e.Data) {
			return fmt.Errorf("%w: a block isn't what %s names", ErrDamaged, e.CID)
		}
	}
	return nil
}

// Size is how many bytes the entries take.
func Size(entries []Entry) int {
	n := headSize
	for _, e := range entries {
		n += entrySize + len(e.Data)
	}
	return n
}

// Encode returns the row for the entries, which have to be in order, with zeros up to size
// if it is shorter.
func Encode(entries []Entry, size int) ([]byte, error) {
	if len(entries) == 0 || len(entries) > 1<<16-1 || entries[len(entries)-1].Kind != Commit {
		return nil, fmt.Errorf("%d recent blocks don't end with a commit", len(entries))
	}
	data := make([]byte, 0, max(size, Size(entries)))
	data = append(data, Version, 0, 0, 0, 0)
	data = binary.BigEndian.AppendUint16(data, uint16(len(entries)))
	for i, e := range entries {
		cid := e.CID.Bytes()
		if len(e.Rev) != revSize || !e.CID.Defined() || len(cid) != cidSize || i > 0 && e.Rev < entries[i-1].Rev {
			return nil, fmt.Errorf("the recent block %s with rev %q has no place in a row", e.CID, e.Rev)
		}
		data = append(append(append(data, e.Kind), e.Rev...), cid...)
		data = binary.BigEndian.AppendUint32(data, uint32(len(e.Data)))
		data = append(data, e.Data...)
	}
	binary.BigEndian.PutUint32(data[1:], crc32.Checksum(data[5:], castagnoli))
	return data[:cap(data)], nil
}
