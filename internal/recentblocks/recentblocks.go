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
	"slices"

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
// such a row then, and one that has a block of a kind that isn't above. See
// models.RecentBlocks for what is worth that.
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

// block is one of a row's, not looked into yet.
type block struct {
	kind           byte
	rev, cid, data []byte
}

// parse checks a row: its version, its sum, that it knows the kind of each block, and that
// the last one, and no other, is the commit root. It
// returns After and the n blocks, for next to take them off one by one. The error is
// ErrDamaged or ErrVersion.
func parse(root, data []byte) (after string, n int, blocks []byte, err error) {
	whole := len(data) >= headSize
	if whole {
		n, blocks = int(binary.BigEndian.Uint16(data[headSize-2:])), data[headSize:]
		var last block
		known, rest := true, blocks
		for i := range n {
			if last, rest, whole = next(rest); !whole {
				break
			}
			known = known && (last.kind == Record || last.kind == Node || last.kind == Commit && i == n-1)
		}
		blocks = blocks[:len(blocks)-len(rest)]
		whole = whole && checksum(data[5:headSize+len(blocks)]) == binary.BigEndian.Uint32(data[1:])
		if whole && !known {
			return "", 0, nil, fmt.Errorf("%w: it has a block of another kind", ErrVersion)
		}
		whole = whole && last.kind == Commit && string(last.cid) == string(root)
	}
	switch {
	case !whole && len(data) > 0 && data[0] > Version && data[0] < maxVersion:
		// If it were one of this version but for its first byte, that byte would be damaged.
		return "", 0, nil, fmt.Errorf("%w: it is of version %d", ErrVersion, data[0])
	case !whole:
		return "", 0, nil, ErrDamaged
	case data[0] != Version:
		return "", 0, nil, fmt.Errorf("%w: its version can't be %d", ErrDamaged, data[0])
	}
	if data[5] != 0 {
		after = string(data[5 : 5+revSize])
	}
	return after, n, blocks, nil
}

// next takes a block off the front of data.
func next(data []byte) (b block, rest []byte, ok bool) {
	if len(data) < entrySize {
		return b, data, false
	}
	size := binary.BigEndian.Uint32(data[entrySize-4:])
	b = block{kind: data[0], rev: data[1 : 1+revSize], cid: data[1+revSize : 1+revSize+cidSize]}
	data = data[entrySize:]
	if uint64(size) > uint64(len(data)) {
		return b, data, false
	}
	b.data = data[:size:size]
	return b, data[size:], true
}

// Decode returns what is in a row whose commit is root. The blocks point into data. The
// error is ErrDamaged or ErrVersion.
func Decode(root, data []byte) (Row, error) {
	after, n, rest, err := parse(root, data)
	if err != nil {
		return Row{}, err
	}
	row := Row{After: after, Entries: make([]Entry, 0, n)}
	for range n {
		var b block
		b, rest, _ = next(rest)
		c, err := cbor.ParseCIDBytes(b.cid)
		if err != nil {
			return Row{}, fmt.Errorf("%w: %w", ErrDamaged, err)
		}
		row.Entries = append(row.Entries, Entry{Kind: b.kind, Rev: string(b.rev), CID: c, Data: b.data})
	}
	return row, nil
}

// Raw is an entry as it is in a row. It points into it.
type Raw struct{ Rev, CID, Data []byte }

// CIDSize is how long each CID in a row is.
const CIDSize = cidSize

// Blocks returns the entries like Decode, but for one who only passes them on.
func Blocks(root, data []byte) ([]Raw, error) {
	_, n, rest, err := parse(root, data)
	if err != nil {
		return nil, err
	}
	blocks := make([]Raw, n)
	for i := range blocks {
		var b block
		b, rest, _ = next(rest)
		blocks[i] = Raw{Rev: b.rev, CID: b.cid, Data: b.data}
	}
	return blocks, nil
}

// Sent is a block as getRepo sends it. It points into the row.
type Sent struct{ CID, Data []byte }

// Since returns what getRepo sends for the repo since a rev, each block once: the commit,
// and then those with a newer rev, the newest first. If the rule of After doesn't tell that
// the row has them all, it returns none, and the error is ErrDamaged or ErrVersion or nil.
//
// Most exports need no more than this, and few of the row's blocks. So it is worth not to
// take the others apart.
func Since(root, data []byte, since string) ([]Sent, error) {
	after, n, rest, err := parse(root, data)
	if err != nil || !(Row{After: after}).HasSince(since) {
		return nil, err
	}
	sent := make([]Sent, 0, 16)
	for i := range n {
		var b block
		if b, rest, _ = next(rest); string(b.rev) > since || i == n-1 {
			sent = append(sent, Sent{CID: b.cid, Data: b.data})
		}
	}
	slices.Reverse(sent)
	// The same bytes can be a record and a tree node.
	all := sent
	sent = sent[:0]
	for _, b := range all {
		if !slices.ContainsFunc(sent, func(other Sent) bool { return string(other.CID) == string(b.CID) }) {
			sent = append(sent, b)
		}
	}
	return sent, nil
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
		if e.Kind != Record && e.Kind != Node && (e.Kind != Commit || i < len(entries)-1) {
			return nil, fmt.Errorf("the recent block %s has the kind %q", e.CID, e.Kind)
		}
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
