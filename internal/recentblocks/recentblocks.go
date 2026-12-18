// Package recentblocks is the format of models.RecentBlocks: the one row that can hold
// the blocks which an account's last commits wrote.
//
// It is a byte for the version, the CRC-32C of that byte and of what follows in four, the
// rev that Row.After is about, the number of blocks in two, and then for each block, the
// one with the oldest rev first: a byte for what it is, its rev, its CID, the length of
// its bytes in four, and the bytes. The repo's commit is the last one. Zeros may follow,
// which the CRC doesn't cover. Numbers are big-endian.
//
// # The rule of After
//
// All that a repo has got since a rev is in its row if the rev is After or a newer one.
// getRepo with since doesn't look anywhere else then. If that isn't true, it leaves blocks
// out without a word, and a relay that asks for them notices much later, if ever. So
// After is true or absent:
//
//   - No row of blocks that belongs to the repo has a rev newer than After. That holds for
//     every kind of block, and also if the row has the same block with an older rev.
//   - Whoever writes a block of the repo to blocks, or moves one there from the row
//     (since it's too large, or since others need the room), sets After to that block's
//     rev in the same transaction, unless After is newer already.
//   - Whoever can't tell what revs blocks has, as after an import, asks it for the newest
//     one. If that isn't a rev, or if nobody asks, After stays empty, and getRepo reads
//     both places. If blocks has none of the repo, every rev is right.
//   - After never goes back, except to what blocks has when it is asked.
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

// Version is the first byte. A later version of cocoon that changes the format has to use
// another one, under maxVersion, with the CRC in the same place. This one refuses to read
// such a row then.
const (
	Version    = 1
	maxVersion = 0x20 // no DAG-CBOR map begins with less
)

// IsRow tells a row from a commit's block.
func IsRow(b []byte) bool { return len(b) > 0 && b[0] < maxVersion }

// Entry is a block of the account's repo, with the rev of the commit that wrote it last.
type Entry struct {
	Kind byte
	Rev  string
	CID  cbor.CID
	Data []byte
}

// Row is what a row holds.
type Row struct {
	// After is a rev, or empty if there is none of which this is known: the repo has no
	// block outside the row that is newer.
	After   string
	Entries []Entry
}

// HasSince tells whether all that the repo has got since a rev is in the row.
func (r Row) HasSince(rev string) bool { return r.After != "" && rev >= r.After }

const (
	revSize   = 13
	headSize  = 1 + 4 + revSize + 2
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

// ErrVersion means that a row is from a later version of cocoon. It isn't damaged, and
// nobody may take it for that, or for empty.
var ErrVersion = errors.New("the row of the account's recent blocks has a format that only a later version of cocoon can read")

func checksum(data []byte) uint32 {
	return crc32.Update(crc32.Checksum([]byte{Version}, castagnoli), castagnoli, data)
}

// Decode returns what is in a row whose commit is root. The blocks point into data. The
// error is ErrDamaged or ErrVersion.
func Decode(root, data []byte) (Row, error) {
	row, err := decode(root, data)
	if err != nil && len(data) > 0 && data[0] > Version && data[0] < maxVersion {
		// If it were one of this version but for its first byte, that byte would be damaged.
		return Row{}, fmt.Errorf("%w: it is of version %d", ErrVersion, data[0])
	} else if err != nil {
		return Row{}, err
	} else if data[0] != Version {
		return Row{}, fmt.Errorf("%w: its version can't be %d", ErrDamaged, data[0])
	}
	return row, nil
}

func decode(root, data []byte) (row Row, err error) {
	if len(data) < headSize {
		return row, ErrDamaged
	}
	sum, n := binary.BigEndian.Uint32(data[1:]), int(binary.BigEndian.Uint16(data[headSize-2:]))
	if after := data[5 : 5+revSize]; after[0] != 0 {
		row.After = string(after)
	}
	summed := data[5:]
	data = data[headSize:]
	entries := make([]Entry, 0, n)
	for range n {
		if len(data) < entrySize {
			return row, ErrDamaged
		}
		e := Entry{Kind: data[0], Rev: string(data[1 : 1+revSize])}
		c, err := cbor.ParseCIDBytes(data[1+revSize : 1+revSize+cidSize])
		if err != nil {
			return row, fmt.Errorf("%w: %w", ErrDamaged, err)
		}
		size := binary.BigEndian.Uint32(data[entrySize-4:])
		data = data[entrySize:]
		if uint64(size) > uint64(len(data)) {
			return row, ErrDamaged
		}
		e.CID, e.Data, data = c, data[:size:size], data[size:]
		entries = append(entries, e)
	}
	if checksum(summed[:len(summed)-len(data)]) != sum {
		return row, ErrDamaged
	}
	if n == 0 || entries[n-1].Kind != Commit || string(entries[n-1].CID.Bytes()) != string(root) {
		return row, ErrDamaged
	}
	row.Entries = entries
	return row, nil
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

// Encode returns the bytes of a row, whose entries have to be in order, with zeros up to
// size if they are fewer.
func Encode(row Row, size int) ([]byte, error) {
	entries := row.Entries
	if len(entries) == 0 || len(entries) > 1<<16-1 || entries[len(entries)-1].Kind != Commit {
		return nil, fmt.Errorf("%d recent blocks don't end with a commit", len(entries))
	}
	after := row.After
	if after == "" {
		after = string(make([]byte, revSize))
	} else if len(after) != revSize || after[0] == 0 {
		return nil, fmt.Errorf("the recent blocks can't be those after rev %q", after)
	}
	data := make([]byte, 0, max(size, Size(entries)))
	data = append(append(data, Version, 0, 0, 0, 0), after...)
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
	binary.BigEndian.PutUint32(data[1:], checksum(data[5:]))
	return data[:cap(data)], nil
}
