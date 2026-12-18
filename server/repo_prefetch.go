package server

import (
	"context"
	"time"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/jcalabro/atmos/cbor"
)

// coldRead is how long it takes at most to read an account's last commit if the
// database's pages are in memory. A variable for tests.
var coldRead = 100 * time.Microsecond

// Each reads the pages that a statement of the commit needs, and says nothing else
// of interest. The rows of an index with the same values are in the order of the
// rowid, so that leads to the one leaf that has a row's entry. A comparison reads all
// of a value; without one SQLite leaves out what doesn't fit on the row's own page.
var (
	prefetchAccountQuery = sqliteread.NewQuery("SELECT (SELECT rev FROM public_blob_indices WHERE did = ?)" +
		", (SELECT seq FROM event_records WHERE did = ? ORDER BY seq DESC LIMIT 1)")
	prefetchRecordQuery = sqliteread.NewQuery("SELECT 1, 1 FROM public_blob_refs WHERE did = ? AND nsid = ? AND rkey = ?" +
		" UNION ALL SELECT value = x'', (SELECT 1 FROM records same INDEXED BY idx_records_backlink WHERE same.backlink = records.backlink AND same.rowid = records.rowid)" +
		" FROM records WHERE did = ? AND nsid = ? AND rkey = ?")
	prefetchBlockQueries = lookups("SELECT value = x''" +
		", (SELECT 1 FROM blocks same INDEXED BY idx_blocks_by_rev WHERE same.did = blocks.did AND same.rev = blocks.rev AND same.rowid = blocks.rowid)" +
		", (SELECT links FROM repeated_records r WHERE r.did = blocks.did AND r.cid = blocks.cid)" +
		" FROM blocks")
)

// prefetch reads what storing the commit will need from the disk, if the account
// isn't in memory. While a commit is stored all other writers wait, and here only
// this one does. Nothing that is read here is used, so it may fail or be out of date.
func (c *repoChange) prefetch(ctx context.Context, w *repoWrite) {
	if !w.cold || w.reader == nil || !w.reader.sqlite() {
		return
	}
	read := func(q *sqliteread.Query, args ...any) {
		if rows, err := w.reader.db.ReadAll(ctx, q, args...); err == nil {
			rows.Close()
		}
	}
	read(prefetchAccountQuery, c.did, c.did)
	for _, r := range c.records {
		read(prefetchRecordQuery, c.did, r.Nsid, r.Rkey, c.did, r.Nsid, r.Rkey)
	}
	written := make([]cbor.CID, len(c.blocks))
	for i, b := range c.blocks {
		written[i] = b.CID
	}
	none := func(*sqliteread.Rows) error { return nil }
	_ = w.reader.lookUp(heldQueries, written, none)
	_ = w.reader.lookUp(prefetchBlockQueries, c.removed, none)
}
