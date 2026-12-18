package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math/bits"
	"slices"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/internal/yield"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	arepo "github.com/jcalabro/atmos/repo"
	"github.com/jcalabro/gt"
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
	work   *yield.Work       // while it reads a whole tree: lets others go on after each block
}

func newBlockReader(ctx context.Context, d *db.DB, did string) *blockReader {
	return &blockReader{ctx: ctx, db: d, did: did, blocks: map[cbor.CID][]byte{}, put: map[cbor.CID]bool{}, used: map[cbor.CID]bool{}}
}

func (r *blockReader) GetBlock(c cbor.CID) ([]byte, error) {
	if r.work != nil {
		r.work.Often()
	}
	if _, ok := r.blocks[c]; !ok {
		if err := r.lookUp(blockQueries, []cbor.CID{c}, r.keep); err != nil {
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

// keep takes the CID and value of a block from a row.
func (r *blockReader) keep(rows *sqliteread.Rows) error {
	if r.work != nil {
		r.work.Often()
	}
	raw, data := rows.Bytes(), rows.Bytes()
	// A CID that atmos can't parse is an older version's and in no tree.
	if c, err := cbor.ParseCIDBytes(raw); err == nil {
		r.blocks[c] = bytes.Clone(data)
	}
	return nil
}

func (r *blockReader) query(q *sqliteread.Query, row func(*sqliteread.Rows) error, args ...any) error {
	rows, err := r.db.ReadAll(r.ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := row(rows); err != nil {
			return err
		}
	}
	return nil
}

// The most CIDs that one statement looks up.
const maxLookups = 256

// lookups returns the statements that look up 1, 2, 4 and so on of an account's
// CIDs. The space is for gorm, which takes a []byte right after a parenthesis
// for a list.
func lookups(query string) []*sqliteread.Query {
	var qs []*sqliteread.Query
	for n := 1; n <= maxLookups; n *= 2 {
		qs = append(qs, sqliteread.NewQuery(query+" WHERE did = ? AND cid IN ( ?"+strings.Repeat(",?", n-1)+")"))
	}
	return qs
}

var (
	blockQueries    = lookups("SELECT cid, value FROM blocks")
	heldQueries     = lookups("SELECT cid FROM blocks")
	repeatedQueries = lookups("SELECT cid, links FROM repeated_records")
)

// lookUp calls row with each row that one of those statements finds for cids.
func (r *blockReader) lookUp(qs []*sqliteread.Query, cids []cbor.CID, row func(*sqliteread.Rows) error) error {
	for cids := range slices.Chunk(cids, maxLookups) {
		size := bits.Len(uint(len(cids) - 1))
		args := []any{r.did}
		for i := range 1 << size {
			args = append(args, cids[min(i, len(cids)-1)].Bytes())
		}
		if err := r.query(qs[size], row, args...); err != nil {
			return err
		}
	}
	return nil
}

func (r *blockReader) sqlite() bool { return r.db.Client().Dialector.Name() == "sqlite" }

// readCommit reads what the commit with that rev stored, in one statement: the
// commit, the tree's root and the nodes down to where it wrote. They are next to
// each other in the database, and most of them are what the next write needs.
func (r *blockReader) readCommit(rev string) error {
	q := commitQuery
	if r.sqlite() {
		q = commitQuerySQLite
	}
	return r.query(q, r.keep, r.did, rev)
}

// An import stores a whole repo with one rev, hence the limit. In SQLite the
// order is that of writing: the records come first, the commit last.
var (
	commitQuery       = sqliteread.NewQuery("SELECT cid, value FROM blocks WHERE did = ? AND rev = ? LIMIT 32")
	commitQuerySQLite = sqliteread.NewQuery("SELECT cid, value FROM blocks WHERE did = ? AND rev = ? ORDER BY rowid DESC LIMIT 32")
)

// span is a subtree and the keys around it: "" at either end of the tree.
type span struct {
	node          cbor.CID
	after, before string
}

// readTree reads all nodes of the tree at root, as far as they can be read, a
// level at a time. It returns their CIDs. Loading the tree says what is wrong
// with those that can't. With keys it reads only the nodes that a change of those
// keys needs.
func (r *blockReader) readTree(root cbor.CID, keys []string) ([]cbor.CID, error) {
	var nodes []cbor.CID
	seen := map[cbor.CID]bool{root: true}
	for level := []span{{node: root}}; len(level) > 0; {
		from := len(nodes)
		for _, s := range level {
			nodes = append(nodes, s.node)
		}
		// PostgreSQL may answer a list of CIDs by going through all blocks of the
		// account. There each node is a lookup.
		if r.sqlite() {
			unread := slices.DeleteFunc(slices.Clone(nodes[from:]), func(c cbor.CID) bool { return r.blocks[c] != nil })
			if err := r.lookUp(blockQueries, unread, r.keep); err != nil {
				return nil, err
			}
		}
		var below []span
		for _, s := range level {
			n, err := repocore.ReadNode(r, s.node)
			if err != nil {
				if r.ctx.Err() != nil {
					return nil, r.ctx.Err()
				}
				continue
			}
			child := func(c gt.Option[cbor.CID], after, before string) {
				// The change of a key takes both of its neighbours.
				touched := func(key string) bool { return key >= after && (before == "" || key <= before) }
				if c.HasVal() && !seen[c.Val()] && (keys == nil || slices.ContainsFunc(keys, touched)) {
					seen[c.Val()] = true
					below = append(below, span{c.Val(), after, before})
				}
			}
			after := s.after
			for i, key := range n.Keys {
				if i == 0 {
					child(n.Data.Left, after, key)
				} else {
					child(n.Data.Entries[i-1].Right, after, key)
				}
				after = key
			}
			if last := len(n.Keys) - 1; last >= 0 {
				child(n.Data.Entries[last].Right, after, s.before)
			} else {
				child(n.Data.Left, after, s.before)
			}
		}
		level = below
	}
	return nodes, nil
}

// stored returns which of cids the account has a block of.
func (r *blockReader) stored(cids []cbor.CID) (map[cbor.CID]bool, error) {
	held := map[cbor.CID]bool{}
	err := r.lookUp(heldQueries, cids, func(rows *sqliteread.Rows) error {
		c, err := cbor.ParseCIDBytes(rows.Bytes())
		held[c] = true
		return err
	})
	return held, err
}

// repeated returns the rows of repeated_records for those of cids that have one.
func (r *blockReader) repeated(cids []cbor.CID) (map[cbor.CID]int32, error) {
	counts := map[cbor.CID]int32{}
	err := r.lookUp(repeatedQueries, cids, func(rows *sqliteread.Rows) error {
		c, err := cbor.ParseCIDBytes(rows.Bytes())
		counts[c] = int32(rows.Int())
		return err
	})
	return counts, err
}

// repoWrite is a repo opened for one write. No opened tree outlives its write, so
// a write that fails leaves nothing behind for the next one.
type repoWrite struct {
	base mst.BlockStore
	repo *openedRepo
	root cbor.CID // the commit it was opened at
	rev  string

	// reader is base, or nil if the tree had to be repaired.
	reader *blockReader
	repair *repoRepair
	old    map[cbor.CID]bool // the tree nodes that were read

	// links counts the links to every block before the write: see
	// models.RepeatedRecord. It is nil if the tree is only read where the write
	// goes: see models.Repo.CheckedRev.
	links repocore.LeafRefs
}

// openForWrite opens the repo at its head. With whole it reads and checks the
// whole tree, and repairs it in memory if atmos refuses it: see prepareRepoRepair.
// keys are those that the write changes.
func (rm *RepoMan) openForWrite(ctx context.Context, repo models.Repo, root cbor.CID, whole bool, keys []string) (*repoWrite, error) {
	if whole {
		w, err := rm.openWhole(ctx, repo, root)
		if needsRepair(err) {
			return rm.openRepaired(ctx, repo)
		}
		return w, err
	}
	w, commit, err := rm.openHead(ctx, repo, root)
	if err != nil {
		return nil, err
	}
	// A single write finds most of its nodes in the last commit.
	if len(keys) > 1 {
		if _, err := w.reader.readTree(commit.Data, keys); err != nil {
			return nil, err
		}
	}
	w.repo = &openedRepo{did: repo.Did, tree: mst.LoadTree(w.base, commit.Data), data: commit.Data, clock: repocore.ClockFor(commit.Rev)}
	return w, nil
}

// openHead reads the repo's last commit.
func (rm *RepoMan) openHead(ctx context.Context, repo models.Repo, root cbor.CID) (*repoWrite, *arepo.Commit, error) {
	r := newBlockReader(ctx, rm.db, repo.Did)
	if err := r.readCommit(repo.Rev); err != nil {
		return nil, nil, err
	}
	commit, err := readRepoCommit(r, root)
	return &repoWrite{base: r, reader: r, old: r.used, root: root, rev: repo.Rev}, commit, err
}

// openWhole reads the whole tree, checks that atmos accepts it and counts its
// links. If only a repair helps, needsRepair says so of the error.
func (rm *RepoMan) openWhole(ctx context.Context, repo models.Repo, root cbor.CID) (*repoWrite, error) {
	w, commit, err := rm.openHead(ctx, repo, root)
	if err != nil {
		return nil, err
	}
	work := yield.Begin()
	w.reader.work = &work
	defer func() {
		w.reader.work = nil
		work.End()
	}()
	nodes, err := w.reader.readTree(commit.Data, nil)
	if err != nil {
		return nil, err
	}
	if w.repo, err = openRepo(w.base, root, repo.Did); err != nil {
		return nil, err
	}
	if err := w.countTree(nodes, &work); err != nil {
		return nil, err
	}
	return w, nil
}

// openRepaired is openWhole for a repo that needs a repair.
func (rm *RepoMan) openRepaired(ctx context.Context, repo models.Repo) (*repoWrite, error) {
	repair, err := rm.s.prepareRepoRepair(ctx, repo, repairOpts{})
	if err != nil {
		return nil, fmt.Errorf("repairing repository: %w", err)
	}
	work := yield.Begin()
	defer work.End()
	w := &repoWrite{base: repair.dbs, repo: repair.repo, root: repair.head, rev: repair.rev, repair: repair, old: map[cbor.CID]bool{}}
	var nodes []cbor.CID
	if err := repocore.WalkNodes(w.base, w.repo.data, func(c cbor.CID) { nodes, w.old[c] = append(nodes, c), true }, nil); err != nil {
		return nil, err
	}
	if err := w.countTree(nodes, &work); err != nil {
		return nil, err
	}
	return w, nil
}

// countTree sets links. nodes are all of the tree's.
func (w *repoWrite) countTree(nodes []cbor.CID, work *yield.Work) error {
	links, err := repocore.BuildLeafRefs(w.repo.tree, work)
	if err != nil {
		return err
	}
	w.links = links
	for _, c := range append(nodes, w.root) {
		w.links[c]++
	}
	return nil
}

// treeUnlike reports whether a write that read only a part of the tree found it
// damaged or other than the counts say. Reading all of it can put both right. It
// can't bring back a missing block.
func treeUnlike(err error) bool {
	return errors.Is(err, mst.ErrInvalidTree) || errors.Is(err, errCountsWrong)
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
	out := repeatedRecords{whole: w.links != nil}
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
	isOld := func(c cbor.CID) bool { return !bs.Wrote(c) || w.old[c] }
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

// headMoved tells whether the repo has another head than repo by now. A write that is
// about to fail asks it: it misses the blocks that another process has removed meanwhile.
func (rm *RepoMan) headMoved(ctx context.Context, repo models.Repo) bool {
	var same bool
	err := rm.db.Raw(ctx, "SELECT EXISTS (SELECT 1 FROM repos WHERE did = ? AND root = ?)", nil, repo.Did, repo.Root).Scan(&same).Error
	return err == nil && !same
}

// saveCheck stores that the whole tree was read and what it showed, for a write
// that was refused, failed or changed nothing. Otherwise a client could have all
// of it read again with every such write. It changes nothing if the repo has moved
// on since, or if the tree needs a repair: that has a rev of its own, which only a
// commit stores.
func (rm *RepoMan) saveCheck(ctx context.Context, did string, w *repoWrite) error {
	if w == nil || w.links == nil {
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
		return c.storeBlocks(exec)
	})
}

// execIn returns an execFunc for the transaction tx.
func execIn(ctx context.Context, tx *db.DB) execFunc {
	return func(query string, args ...any) (int64, error) { return tx.Do(ctx, query, args...) }
}
