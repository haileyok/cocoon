package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
)

// blockReader reads an account's blocks for one write and keeps them until the
// write is done. It keeps the blocks put to it too, and stores none.
type blockReader struct {
	ctx    context.Context
	db     *db.DB
	did    string
	blocks map[cbor.CID][]byte
	put    map[cbor.CID]bool // not read from the database
	used   map[cbor.CID]bool // read from there and asked for
}

func newBlockReader(ctx context.Context, d *db.DB, did string) *blockReader {
	return &blockReader{ctx: ctx, db: d, did: did, blocks: map[cbor.CID][]byte{}, put: map[cbor.CID]bool{}, used: map[cbor.CID]bool{}}
}

func (r *blockReader) GetBlock(c cbor.CID) ([]byte, error) {
	if _, ok := r.blocks[c]; !ok {
		if err := r.query("SELECT cid, value FROM blocks WHERE did = ? AND cid = ?", r.did, c.Bytes()); err != nil {
			return nil, err
		}
	}
	b, ok := r.blocks[c]
	if !ok {
		return nil, fmt.Errorf("%w: %s", mst.ErrBlockNotFound, c)
	}
	if !r.put[c] {
		r.used[c] = true
	}
	return b, nil
}

func (r *blockReader) PutBlock(c cbor.CID, data []byte) error {
	if !r.used[c] {
		r.put[c] = true
		r.blocks[c] = data
	}
	return nil
}

// query keeps the blocks, CID and value, that a statement returns.
func (r *blockReader) query(query string, args ...any) error {
	rows, err := r.db.Raw(r.ctx, query, nil, args...).Rows()
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw, data []byte
		if err := rows.Scan(&raw, &data); err != nil {
			return err
		}
		// A CID that atmos can't parse is an older version's and in no tree.
		if c, err := cbor.ParseCIDBytes(raw); err == nil {
			r.blocks[c] = data
		}
	}
	return rows.Err()
}

func (r *blockReader) sqlite() bool { return r.db.Client().Dialector.Name() == "sqlite" }

// readCommit reads what the commit with that rev stored, in one statement: the
// commit, the tree's root and the nodes down to where it wrote. They are next to
// each other in the database, and most of them are what the next write needs.
func (r *blockReader) readCommit(rev string) error {
	last := ""
	if r.sqlite() {
		last = " ORDER BY rowid DESC" // the records come first, the commit last
	}
	// An import stores a whole repo with one rev.
	return r.query("SELECT cid, value FROM blocks WHERE did = ? AND rev = ?"+last+" LIMIT 32", r.did, rev)
}

// The most blocks that one statement looks up.
const maxBlockLookups = 256

// readTree reads all nodes of the tree at root, as far as they can be read, a
// level at a time. It returns their CIDs. Loading the tree says what is wrong
// with those that can't.
func (r *blockReader) readTree(root cbor.CID) ([]cbor.CID, error) {
	var nodes []cbor.CID
	seen := map[cbor.CID]bool{root: true}
	for level := []cbor.CID{root}; len(level) > 0; {
		// PostgreSQL may answer a list of CIDs by going through all blocks of the
		// account. There each node is a lookup.
		if r.sqlite() {
			for cids := range slices.Chunk(level, maxBlockLookups) {
				raw := make([][]byte, len(cids))
				for i, c := range cids {
					raw[i] = c.Bytes()
				}
				if err := r.query("SELECT cid, value FROM blocks WHERE did = ? AND cid IN ?", r.did, raw); err != nil {
					return nil, err
				}
			}
		}
		nodes = append(nodes, level...)
		var below []cbor.CID
		for _, c := range level {
			n, err := repocore.ReadNode(r, c)
			if err != nil {
				if r.ctx.Err() != nil {
					return nil, r.ctx.Err()
				}
				continue
			}
			for _, child := range n.Children() {
				if !seen[child] {
					seen[child] = true
					below = append(below, child)
				}
			}
		}
		level = below
	}
	return nodes, nil
}

// stored returns which of cids the account has a block of.
func (r *blockReader) stored(cids []cbor.CID) (map[cbor.CID]bool, error) {
	held := map[cbor.CID]bool{}
	for _, c := range cids {
		var n int
		if err := r.db.Raw(r.ctx, "SELECT COUNT(*) FROM blocks WHERE did = ? AND cid = ?", nil, r.did, c.Bytes()).Scan(&n).Error; err != nil {
			return nil, err
		}
		if n > 0 {
			held[c] = true
		}
	}
	return held, nil
}

// repeated returns the rows of repeated_records for those of cids that have one.
func (r *blockReader) repeated(cids []cbor.CID) (map[cbor.CID]int32, error) {
	counts := map[cbor.CID]int32{}
	if len(cids) == 0 {
		return counts, nil
	}
	raw := make([][]byte, len(cids))
	for i, c := range cids {
		raw[i] = c.Bytes()
	}
	var rows []models.RepeatedRecord
	if err := r.db.Raw(r.ctx, "SELECT cid, links FROM repeated_records WHERE did = ? AND cid IN ?", nil, r.did, raw).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, row := range rows {
		c, err := cbor.ParseCIDBytes(row.Cid)
		if err != nil {
			return nil, err
		}
		counts[c] = int32(row.Links)
	}
	return counts, nil
}

// repoWrite is a repo opened for one write. No opened tree outlives its write, so
// a write that fails leaves nothing behind for the next one.
type repoWrite struct {
	base mst.BlockStore
	repo *openedRepo
	root cbor.CID // the commit it was opened at
	rev  string

	// reader is base unless the tree had to be repaired.
	reader *blockReader
	repair *repoRepair

	// links counts the links to every block before the write: see
	// models.RepeatedRecord. It is nil if the tree is only read where the write
	// goes: see models.Repo.CheckedRev.
	links repocore.LeafRefs
}

// openForWrite opens the repo at its head. With whole it reads and checks the
// whole tree, and repairs it in memory if atmos refuses it: see prepareRepoRepair.
func (rm *RepoMan) openForWrite(ctx context.Context, repo models.Repo, root cbor.CID, whole bool) (*repoWrite, error) {
	r := newBlockReader(ctx, rm.db, repo.Did)
	if err := r.readCommit(repo.Rev); err != nil {
		return nil, err
	}
	commit, err := readRepoCommit(r, root)
	if err != nil {
		return nil, err
	}
	w := &repoWrite{base: r, reader: r, root: root, rev: repo.Rev}
	if !whole {
		w.repo = &openedRepo{did: repo.Did, tree: mst.LoadTree(r, commit.Data), data: commit.Data, clock: repocore.ClockFor(commit.Rev)}
		return w, nil
	}
	nodes, err := r.readTree(commit.Data)
	if err != nil {
		return nil, err
	}
	w.repo, err = openRepo(r, root, repo.Did)
	if needsRepair(err) {
		w.repair, err = rm.s.prepareRepoRepair(ctx, repo, repairOpts{})
		if err != nil {
			return nil, fmt.Errorf("repairing repository: %w", err)
		}
		w.base, w.reader, w.repo, w.root, w.rev = w.repair.dbs, nil, w.repair.repo, w.repair.head, w.repair.rev
	}
	if err != nil {
		return nil, err
	}
	if w.links, err = repocore.BuildLeafRefs(w.repo.tree); err != nil {
		return nil, err
	}
	if w.repair == nil {
		for _, c := range append(nodes, root) {
			w.links[c]++
		}
	}
	return w, nil
}

// treeUnlike reports whether a write that read only a part of the tree found it
// damaged or other than expected. Reading all of it then says what is wrong.
func treeUnlike(err error) bool {
	return errors.Is(err, mst.ErrInvalidTree) || errors.Is(err, mst.ErrBlockNotFound) || errors.Is(err, errCountsWrong)
}

// repeatedLinks returns the rows that repeated_records has for links.
func repeatedLinks(links repocore.LeafRefs) map[cbor.CID]int32 {
	rows := map[cbor.CID]int32{}
	for c, n := range links {
		if n > 1 {
			rows[c] = n
		}
	}
	return rows
}

// count returns how many links each block has after the commit of ops, and what
// the commit does to repeated_records. Unless the whole tree was read, it counts
// only the records that the batch touched. written are those that it put. Call it
// once the commit's blocks are in bs.
func (w *repoWrite) count(bs *recording_blockstore.RecordingBlockstore, diff *repocore.Diff, ops []*repocore.Op, written []cbor.CID, newCommit cbor.CID) (repocore.LeafRefs, repeatedRecords, error) {
	out := repeatedRecords{whole: w.links != nil, unsure: w.repair != nil}
	var links repocore.LeafRefs
	var rows map[cbor.CID]int32
	var replaced []cbor.CID
	if out.whole {
		links = maps.Clone(w.links) // saveCheck needs those from before
	} else {
		for _, op := range ops {
			if op.Prev != nil && !slices.Contains(replaced, *op.Prev) {
				replaced = append(replaced, *op.Prev)
			}
		}
		var err error
		if rows, err = w.reader.repeated(replaced); err != nil {
			return nil, out, err
		}
		if links, err = countLinks(ops, written, rows, w.reader.stored); err != nil {
			return nil, out, err
		}
	}
	found := func(c cbor.CID) bool { return links[c] > 0 }
	fresh := map[cbor.CID]int32{}
	for _, c := range written {
		if !found(c) {
			fresh[c] = 0
		}
	}
	links.Apply(ops)
	for c := range fresh {
		fresh[c] = links[c]
	}

	// The tree's own links. A node that the write neither made nor read is an old
	// one, and so is one that it read and that ended up as it was.
	isOld := func(c cbor.CID) bool { return !bs.Wrote(c) || w.reader != nil && w.reader.used[c] }
	for _, c := range append(slices.Clone(diff.RemovedNodes), w.root) {
		if links[c]--; links[c] <= 0 {
			delete(links, c)
		}
	}
	tracked := func(c cbor.CID) bool { return out.whole || slices.Contains(replaced, c) }
	for c := range diff.NewNodes {
		if tracked(c) && !isOld(c) {
			links[c]++
		}
	}
	if tracked(newCommit) {
		links[newCommit]++
	}
	if out.whole {
		out.counts = repeatedLinks(links)
		return links, out, nil
	}

	out.counts, out.fresh, out.known = map[cbor.CID]int32{}, map[cbor.CID]int32{}, maps.Clone(w.reader.used)
	for _, c := range replaced {
		out.known[c] = true
		if links[c] > 1 {
			out.counts[c] = links[c]
		} else if rows[c] > 0 {
			out.counts[c] = 0
		}
	}
	for _, c := range written {
		if fresh[c] > 0 {
			out.fresh[c] = fresh[c]
		} else {
			out.known[c] = true
		}
	}
	return links, out, nil
}

// saveCheck stores that the whole tree was read and what it showed, for a write
// that was refused, failed or changed nothing. Otherwise a client could have all
// of it read again with every such write. It changes nothing if the tree needs a
// repair, which only a commit stores, or if the repo has moved on since.
func (rm *RepoMan) saveCheck(ctx context.Context, did string, w *repoWrite) error {
	if w == nil || w.links == nil || w.repair != nil {
		return nil
	}
	// The client may be gone, but the work is done.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	c := repoChange{did: did, rev: w.rev, repeats: repeatedRecords{whole: true, counts: repeatedLinks(w.links)}}
	return rm.db.Transaction(ctx, func(tx *db.DB) error {
		exec := execIn(ctx, tx)
		n, err := exec("UPDATE repos SET checked_rev = ? WHERE did = ? AND rev = ? AND root = ?", w.rev, did, w.rev, w.root.Bytes())
		if err != nil || n == 0 {
			return err
		}
		_, err = c.storeBlocks(exec)
		return err
	})
}

// execIn returns an execFunc for the transaction tx.
func execIn(ctx context.Context, tx *db.DB) execFunc {
	return func(query string, args ...any) (int64, error) {
		res := tx.Exec(ctx, query, nil, args...)
		return res.RowsAffected, res.Error
	}
}
