// Package sqlite_blockstore stores a repo's blocks in the blocks table. It
// implements atmos's mst.BlockStore; rows keep the layout they always had
// (did, cid bytes, rev, value).
package sqlite_blockstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/haileyok/cocoon/internal/carutil"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/recentblocks"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	"gorm.io/gorm/clause"
)

type SqliteBlockstore struct {
	ctx      context.Context
	db       *db.DB
	did      string
	readonly bool
	rev      string // of the blocks written; see AtRev
	inserts  map[cbor.CID][]byte

	// recent are the blocks of the account's row in recent_blocks, once looked is
	// set. A block may move from there to blocks, but never back. So what a store
	// has read once is good for every later look: what isn't in it is in blocks, or
	// gone.
	recent map[cbor.CID][]byte
	looked bool
}

// New returns a store that writes each block to the database as it is put.
// ctx is used for every query the store makes.
func New(ctx context.Context, did string, db *db.DB) *SqliteBlockstore {
	return &SqliteBlockstore{ctx: ctx, did: did, db: db, inserts: map[cbor.CID][]byte{}}
}

// NewReadOnly returns a store that keeps put blocks in memory only.
func NewReadOnly(ctx context.Context, did string, db *db.DB) *SqliteBlockstore {
	return &SqliteBlockstore{ctx: ctx, did: did, db: db, readonly: true, inserts: map[cbor.CID][]byte{}}
}

// AtRev makes the store write its blocks with the rev of the commit they belong
// to, and returns it. getRepo's since goes by that rev. Without it each block
// gets a rev of its own, from the time it is written.
func (bs *SqliteBlockstore) AtRev(rev string) *SqliteBlockstore {
	bs.rev = rev
	return bs
}

// GetBlock returns a block put to this store or stored for the repo. A
// missing block is an error wrapping mst.ErrBlockNotFound.
func (bs *SqliteBlockstore) GetBlock(c cbor.CID) ([]byte, error) {
	if b, ok := bs.inserts[c]; ok {
		return b, nil
	}
	b, err := bs.GetRaw(c.Bytes())
	if err != nil && errors.Is(err, mst.ErrBlockNotFound) {
		return nil, fmt.Errorf("%w: %s", mst.ErrBlockNotFound, c)
	}
	return b, err
}

// GetRaw returns the stored row whose cid column equals raw byte for byte.
// It serves CIDs atmos cannot represent (CIDv0, other hashes), which a
// stored row may still carry. A missing row wraps mst.ErrBlockNotFound.
func (bs *SqliteBlockstore) GetRaw(raw []byte) ([]byte, error) {
	if !bs.looked {
		return bs.firstLook(raw)
	}
	if b, ok := bs.inRecent(raw); ok {
		return b, nil
	}
	rows, err := bs.db.ReadAll(bs.ctx, blockQuery, bs.did, raw)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, mst.ErrBlockNotFound
	}
	return bytes.Clone(rows.Bytes()), nil
}

// firstLook looks into both tables in one statement, so at one state of the repo.
func (bs *SqliteBlockstore) firstLook(raw []byte) ([]byte, error) {
	rows, err := bs.db.ReadAll(bs.ctx, firstBlockQuery, bs.did, raw, bs.did)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var block []byte
	var recent map[cbor.CID][]byte
	for rows.Next() {
		root, value := rows.Bytes(), bytes.Clone(rows.Bytes())
		if len(root) == 0 {
			block = value
			continue
		}
		row, err := recentblocks.Decode(root, value)
		if err != nil {
			return nil, err
		}
		recent = make(map[cbor.CID][]byte, len(row.Entries))
		for _, e := range row.Entries {
			recent[e.CID] = e.Data
		}
	}
	bs.recent, bs.looked = recent, true
	if block != nil {
		return block, nil
	}
	if b, ok := bs.inRecent(raw); ok {
		return b, nil
	}
	return nil, mst.ErrBlockNotFound
}

func (bs *SqliteBlockstore) inRecent(raw []byte) ([]byte, bool) {
	if len(bs.recent) == 0 {
		return nil, false
	}
	c, err := cbor.ParseCIDBytes(raw)
	if err != nil {
		return nil, false // an older version's
	}
	b, ok := bs.recent[c]
	return bytes.Clone(b), ok
}

var (
	blockQuery      = sqliteread.NewQuery("SELECT value FROM blocks WHERE did = ? AND cid = ?")
	firstBlockQuery = sqliteread.NewQuery("SELECT NULL, value FROM blocks WHERE did = ? AND cid = ?" +
		" UNION ALL SELECT root, data FROM recent_blocks WHERE did = ? AND " + recentblocks.Current)
)

// PutBlock stores a block, and writes it to the database unless the store
// is read-only.
func (bs *SqliteBlockstore) PutBlock(c cbor.CID, data []byte) error {
	bs.inserts[c] = data
	if bs.readonly {
		return nil
	}
	rev := bs.rev
	if rev == "" {
		rev = atmos.NewTIDNow(0).String()
	}
	b := models.Block{
		Did:   bs.did,
		Cid:   c.Bytes(),
		Rev:   rev,
		Value: data,
	}
	return bs.db.Create(bs.ctx, &b, []clause.Expression{clause.OnConflict{
		Columns:   []clause.Column{{Name: "did"}, {Name: "cid"}},
		UpdateAll: true,
	}}).Error
}

// PutMany writes blocks as PutBlock would, one row each, but in multi-row INSERT statements instead of one per block. A
// commit's blocks are written inside the write transaction that holds
// SQLite's single write lock, so statement count is what the lock waits on.
func (bs *SqliteBlockstore) PutMany(blocks []carutil.Block) error {
	if len(blocks) == 0 {
		return nil
	}
	rows := make([]models.Block, len(blocks))
	// A clock keeps the revs strictly increasing in write order; separate
	// NewTIDNow calls can repeat within a microsecond.
	clock := atmos.NewTIDClock(0)
	for i, b := range blocks {
		bs.inserts[b.CID] = b.Data
		rev := bs.rev
		if rev == "" {
			rev = clock.Next().String()
		}
		rows[i] = models.Block{
			Did:   bs.did,
			Cid:   b.CID.Bytes(),
			Rev:   rev,
			Value: b.Data,
		}
	}
	if bs.readonly {
		return nil
	}
	// 4 columns a row; 200 rows stays far below SQLite's variable limit.
	const batch = 200
	for i := 0; i < len(rows); i += batch {
		chunk := rows[i:min(i+batch, len(rows))]
		if err := bs.db.Create(bs.ctx, &chunk, []clause.Expression{clause.OnConflict{
			Columns:   []clause.Column{{Name: "did"}, {Name: "cid"}},
			UpdateAll: true,
		}}).Error; err != nil {
			return err
		}
	}
	return nil
}

// DeleteRaw removes the rows whose cid column equals one of raw, byte for
// byte, in one transaction. It can delete rows atmos cannot parse (CIDv0).
func (bs *SqliteBlockstore) DeleteRaw(ctx context.Context, raw [][]byte) error {
	if len(raw) == 0 {
		return nil
	}
	return bs.db.Transaction(ctx, func(tx *db.DB) error { return bs.deleteRaw(ctx, tx, raw) })
}

// maxDeletes is how many blocks one statement deletes. A power of two.
const maxDeletes = 256

func (bs *SqliteBlockstore) deleteRaw(ctx context.Context, tx *db.DB, raw [][]byte) error {
	if bs.readonly {
		return fmt.Errorf("cannot delete from readonly blockstore")
	}
	if tx.Client().Dialector.Name() != "sqlite" {
		// Postgres may look up a list of CIDs by did alone, in the index on
		// (did, rev), and go through all blocks of the account. It did so for
		// four CIDs of an account that had grown since the last ANALYZE.
		for _, c := range raw {
			if err := tx.Exec(ctx, "DELETE FROM blocks WHERE did = ? AND cid = ?", nil, bs.did, c).Error; err != nil {
				return err
			}
		}
		return nil
	}
	for chunk := range slices.Chunk(raw, maxDeletes) {
		// Repeat the last CID up to a power of two. Each length is a statement
		// of its own, and a connection keeps only so many prepared.
		list := slices.Clone(chunk)
		for len(list)&(len(list)-1) != 0 {
			list = append(list, chunk[len(chunk)-1])
		}
		if err := tx.Exec(ctx, "DELETE FROM blocks WHERE did = ? AND cid IN ?", nil, bs.did, list).Error; err != nil {
			return err
		}
	}
	return nil
}
