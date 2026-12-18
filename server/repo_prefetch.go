package server

import (
	"context"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/jcalabro/atmos/cbor"
)

// Each reads the pages that a statement of the commit needs, and says nothing else
// of interest. The rows of an index with the same values are in the order of the
// rowid, so that leads to the one leaf that has a row's entry. A comparison reads all
// of a value; without one SQLite leaves out what doesn't fit on the row's own page.
var (
	prefetchAccountQuery = sqliteread.NewQuery("SELECT (SELECT rev FROM public_blob_indices WHERE did = ?)" +
		", (SELECT seq FROM event_records WHERE did = ? ORDER BY seq DESC LIMIT 1)")
	prefetchBlobsQuery  = sqliteread.NewQuery("SELECT 1 FROM public_blob_refs WHERE did = ? AND nsid = ? AND rkey = ?")
	prefetchRecordQuery = sqliteread.NewQuery("SELECT value = x'', (SELECT 1 FROM records same INDEXED BY idx_records_backlink WHERE same.backlink = records.backlink AND same.rowid = records.rowid)" +
		" FROM records WHERE did = ? AND nsid = ? AND rkey = ?")
	prefetchBlockQueries = lookups("SELECT value = x''" +
		", (SELECT 1 FROM blocks same INDEXED BY idx_blocks_by_rev WHERE same.did = blocks.did AND same.rev = blocks.rev AND same.rowid = blocks.rowid)" +
		", (SELECT links FROM repeated_records r WHERE r.did = blocks.did AND r.cid = blocks.cid)" +
		" FROM blocks")
)

// prefetch reads what storing the commit will need, for an account that isn't in
// memory. While a commit is stored all other writers wait for the disk too, and here
// only this one does. Nothing that is read here is used, so it may fail or be out of
// date.
//
// One write at a time prefetches. The one that stores its commit has reads left, as
// not all can be known before, and on a slow disk they would queue behind those of
// every other write that prefetches.
func (rm *RepoMan) prefetch(ctx context.Context, c *repoChange, w *repoWrite) {
	if w.reader == nil || !w.reader.sqlite() {
		return
	}
	select {
	case rm.prefetching <- struct{}{}:
		defer func() { <-rm.prefetching }()
	case <-ctx.Done():
		return
	}
	read := func(q *sqliteread.Query, args ...any) {
		if rows, err := w.reader.db.ReadAll(ctx, q, args...); err == nil {
			rows.Close()
		}
	}
	read(prefetchAccountQuery, c.did, c.did)
	for i, r := range c.records {
		// Not for those that storeNewRecord stores.
		if blobs, err := storedBlobCids(r); !c.created[i] || err != nil || len(blobs) > 0 {
			read(prefetchBlobsQuery, c.did, r.Nsid, r.Rkey)
		}
		read(prefetchRecordQuery, c.did, r.Nsid, r.Rkey)
	}
	written := make([]cbor.CID, len(c.blocks))
	for i, b := range c.blocks {
		written[i] = b.CID
	}
	none := func(*sqliteread.Rows) error { return nil }
	_ = w.reader.lookUp(heldQueries, written, none)
	_ = w.reader.lookUp(prefetchBlockQueries, c.removed, none)
}
