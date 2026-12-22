package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"hash/maphash"
	"slices"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// On SQLite every account's writes wait for the transaction that has the write
// lock, and an import can change millions of rows. So it makes many short ones:
//
//  1. Note in unfinished_imports that the import has begun, and remove the
//     account's row in public_blob_indices, so that its references count as
//     incomplete and no blob is freed by them.
//  2. Add the imported blocks to the old ones.
//  3. Make the records, the references to blobs and their counts those of the
//     imported repo.
//  4. Make the imported commit the repo's head. With this one transaction the
//     import has happened.
//  5. Remove the blocks that only the old repo had, and the note.
//
// All that time the import holds the repo's write lock, and repoGates keep
// readers away. If it stops before the fourth step, settleImport goes back to
// the old repo. It needs only the head for that: its blocks are all still there,
// and the rest follows from them.
//
// The lock and the gates are in the memory of each process, and at an update two servers
// can have the database for a while. A server that starts can't tell whether the one that
// noted an import still works on it, and doesn't wait to find out: it takes the note over
// and goes back. Each transaction of an import, or of going back, begins with a look
// whether the note is still its own (see repoRows.mine), so the other one stops then.

// importBatchRows and importBatchBytes are how much an import changes in one
// transaction. The bytes are those that reach the database, roughly: a key
// counts once for the table and once for each index it is in. A transaction writes
// every page that it changes to the disk, so larger ones write less in all, but
// other writers wait longer for each. Variables, so that tests can make them small.
var (
	importBatchRows  = 2000
	importBatchBytes = 1 << 20
)

// importCheckpointWait is how long an import waits for a checkpoint (see patientWALPages).
// Then it goes on anyway, so that it ends: until then the account can't be written to. A
// variable, so that tests can make it short.
var importCheckpointWait = 10 * time.Minute

// importPageRows is how many rows are read at a time where reading all of them
// would take too much memory.
var importPageRows = 500

// errImportTaken means that another process has begun to import this repo or to undo an
// import, so the rows are its business now.
var errImportTaken = errors.New("another process has taken over the import of the repository")

// storeImport makes im the repo of did, whose write lock the caller holds and
// whose head is oldRoot. root is the new head, the commit of im's tree, which has
// the rev rev.
func (s *Server) storeImport(ctx context.Context, did string, oldRoot []byte, im *repocore.Import, root cbor.CID, commit []byte, rev string) error {
	// Half an import has to be undone, so from here on it doesn't stop when the
	// client leaves.
	ctx, release := s.imports.detach(ctx)
	defer release()
	s.repoGates.shut(did)
	r := &repoRows{s: s, ctx: ctx, did: did, owner: rand.Text()}
	noted := false
	err := func() error {
		if err := s.db.Transaction(ctx, func(tx *db.DB) error {
			// There can be a note of an import that could not be undone. This one
			// is how the owner gets out of that.
			if err := tx.Save(ctx, &models.UnfinishedImport{Did: did, CreatedAt: time.Now(), Owner: r.owner}, nil).Error; err != nil {
				return err
			}
			if err := tx.Raw(ctx, "SELECT root FROM repos WHERE did = ?", nil, did).Row().Scan(&r.root); err != nil {
				return err
			}
			if !bytes.Equal(r.root, oldRoot) {
				return errHeadMoved
			}
			return tx.Exec(ctx, "DELETE FROM public_blob_indices WHERE did = ?", nil, did).Error
		}); err != nil {
			return err
		}
		noted = true
		if err := r.addBlocks(im, carutil.Block{CID: root, Data: commit}, rev); err != nil {
			return fmt.Errorf("adding blocks: %w", err)
		}
		if err := r.replaceRecords(importTree{im}, rev); err != nil {
			return err
		}
		return s.db.Transaction(ctx, func(tx *db.DB) error {
			if err := r.mine(tx); err != nil {
				return err
			}
			// Blocks that both repos have keep the rev they were written with, so
			// since can't tell what is new to a client with an older rev than this.
			res := tx.Exec(ctx, "UPDATE repos SET root = ?, rev = ?, written_rev = ?, since_floor = ? WHERE did = ? AND root IS NOT DISTINCT FROM ?", nil, root.Bytes(), rev, rev, rev, did, r.root)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected != 1 {
				return errHeadMoved
			}
			// If there is a row still, it is a damaged one of the old repo.
			if err := tx.Exec(ctx, "DELETE FROM recent_blocks WHERE did = ?", nil, did).Error; err != nil {
				return err
			}
			if err := tx.Save(ctx, &models.PublicBlobIndex{Did: did, Complete: true, Rev: rev}, nil).Error; err != nil {
				return err
			}
			return tx.Exec(ctx, "UPDATE unfinished_imports SET switched = ? WHERE did = ?", nil, true, did).Error
		})
	}()
	if err != nil {
		if ctx.Err() != nil {
			// The next start goes back, or finds that the head has changed.
			s.repoGates.settle(did, errRepoUnsettled)
			return errImportStopped
		}
		// Whatever went wrong may come from another process: it changes what this reads.
		// Without a note of its own this has changed nothing, and nobody took it over.
		if noted {
			if now := s.db.Transaction(ctx, r.mine); errors.Is(now, errImportTaken) || errors.Is(now, errHeadMoved) {
				err = now
			}
		}
		if errors.Is(err, errImportTaken) {
			s.logger.Warn("another process has taken over the import of a repo, and undoes it", "did", did)
			s.repoGates.settle(did, errRepoUnsettled) // see openSettled
			return errImportConflict
		}
		if errors.Is(err, errHeadMoved) {
			err = errImportConflict
		}
		// A COMMIT can take effect and still report an error.
		switched, undoErr := s.settleImport(ctx, did)
		if switched {
			s.logger.Warn("a repo was imported although its transaction reported an error", "did", did, "error", err)
			if undoErr != nil {
				s.logger.Error("the blocks of an imported repo's predecessor are left; will try again", "did", did, "error", undoErr)
			}
			return nil
		}
		return errors.Join(err, undoErr)
	}

	r.root = root.Bytes()
	err = r.removeBlocks(func(c cbor.CID) bool { return c == root || im.Has(c) })
	if err == nil {
		err = r.finish()
	}
	if errors.Is(err, errHeadMoved) {
		_, err = s.settleImport(ctx, did)
	}
	switch {
	case errors.Is(err, errImportTaken):
		s.logger.Info("another process removes the blocks of an imported repo's predecessor", "did", did)
	case err != nil && ctx.Err() != nil:
		s.logger.Info("the server stops before the blocks of an imported repo's predecessor are removed; the next start does it", "did", did)
	case err != nil:
		s.logger.Error("the blocks of an imported repo's predecessor are left; will try again", "did", did, "error", err)
	}
	s.openRepo(did)
	return nil
}

// settleImport finishes or undoes an import of did that stopped halfway, if there
// is one. The caller holds the repo's write lock. switched tells that the head
// is the imported repo's; what may be left then does no harm.
//
// It takes the import over, whoever was at it. On PostgreSQL that waits for a transaction
// that the other one is in, as mine locks the note. So all that the other one ever stores is
// there by then, and followHead finds it.
func (s *Server) settleImport(ctx context.Context, did string) (switched bool, err error) {
	var note models.UnfinishedImport
	r := &repoRows{s: s, ctx: ctx, did: did, owner: rand.Text()}
	if err := s.db.Transaction(ctx, func(tx *db.DB) error {
		return tx.Raw(ctx, "UPDATE unfinished_imports SET owner = ? WHERE did = ? RETURNING did, switched", nil, r.owner, did).Scan(&note).Error
	}); err != nil {
		s.repoGates.settle(did, errRepoUnsettled)
		return false, fmt.Errorf("looking for an unfinished import: %w", err)
	}
	if note.Did == "" {
		s.openRepo(did)
		return false, nil
	}
	if !note.Switched {
		s.repoGates.shut(did)
	}
	for try := 1; ; try++ {
		err = r.followHead(note.Switched)
		if err == nil || try == writeTries {
			break
		}
		// The same here: the blocks of the head that this followed can be gone.
		now := s.db.Transaction(ctx, r.mine)
		if errors.Is(now, errImportTaken) {
			err = errImportTaken
		}
		if !errors.Is(now, errHeadMoved) {
			break
		}
	}
	if err != nil && !note.Switched {
		s.repoGates.settle(did, errRepoUnsettled)
		return false, fmt.Errorf("undoing an import of %s: %w", did, err)
	}
	s.openRepo(did)
	if err != nil {
		return true, fmt.Errorf("removing what an import of %s replaced: %w", did, err)
	}
	return note.Switched, nil
}

// openSettled lets readers in to the repos whose import another process has settled.
func (s *Server) openSettled(ctx context.Context) {
	for _, did := range s.repoGates.allBroken() {
		var notes int64
		if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM unfinished_imports WHERE did = ?", nil, did).Scan(&notes).Error; err != nil || notes > 0 {
			continue
		}
		unlock, err := s.waitForRepoWrite(ctx, did)
		if err != nil {
			return
		}
		if _, err := s.settleImport(ctx, did); err != nil && ctx.Err() == nil {
			s.logger.Error("an unfinished import could not be settled; will try again", "did", did, "error", err)
		}
		unlock()
	}
}

// followHead makes the rows of the repo those of its head. If blocksOnly is
// set, the records are known to be.
func (r *repoRows) followHead(blocksOnly bool) error {
	s, ctx, did := r.s, r.ctx, r.did
	var repo models.Repo
	if err := s.db.Raw(ctx, "SELECT did, root, rev FROM repos WHERE did = ?", nil, did).Scan(&repo).Error; err != nil {
		return fmt.Errorf("reading the head: %w", err)
	}
	if repo.Did == "" {
		// The account is gone, and its deletion removes the rows.
		return s.db.Exec(ctx, "DELETE FROM unfinished_imports WHERE did = ? AND owner = ?", nil, did, r.owner).Error
	}
	// A later version may have gone on with this repo since the import, or before it.
	if err := s.unpackRecentBlocks(ctx, s.db, did); err != nil {
		return fmt.Errorf("moving the recent blocks: %w", err)
	}
	if err := s.db.Raw(ctx, "SELECT did, root, rev FROM repos WHERE did = ?", nil, did).Scan(&repo).Error; err != nil {
		return fmt.Errorf("reading the head: %w", err)
	}
	r.root = repo.Root
	head := &headTree{repoRows: r, store: sqlite_blockstore.NewReadOnly(ctx, did, s.db)}
	rev := ""
	live := map[cbor.CID]bool{} // every stored block; true once the head is known to need it
	if len(repo.Root) > 0 {
		if err := r.eachBlock(func(raw []byte) {
			if c, err := cbor.ParseCIDBytes(raw); err == nil {
				live[c] = false
			}
		}); err != nil {
			return err
		}
		root, err := repoRootCID(repo.Root)
		if err != nil {
			return fmt.Errorf("parsing the head: %w", err)
		}
		commit, err := readRepoCommit(head.store, root)
		if err != nil {
			return fmt.Errorf("reading the head: %w", err)
		}
		live[root], head.data, rev = true, &commit.Data, commit.Rev
		// Before anything is removed. If the repo was broken before the import,
		// there is no way back, and its rows are all that is left of it.
		missing := 0
		if err := repocore.WalkNodes(head.store, commit.Data, func(c cbor.CID) { live[c] = true }, func(_ string, c cbor.CID) {
			if _, ok := live[c]; !ok {
				missing++
				return
			}
			live[c] = true
		}); err != nil {
			return fmt.Errorf("reading the tree: %w", err)
		}
		if missing > 0 {
			return fmt.Errorf("%d records have no block", missing)
		}
	}
	// A record that another process wrote while such a block of it was here counts as
	// linked twice. The next write counts anew, as after gc-repos. That is settled before
	// the blocks go: a write that comes in between moves the head, so this starts over.
	if err := r.transact(func(tx *db.DB) error {
		return tx.Exec(ctx, "UPDATE repos SET checked_rev = '' WHERE did = ? AND checked_rev <> ''", nil, did).Error
	}); err != nil {
		return err
	}
	if err := r.removeBlocks(func(c cbor.CID) bool { return live[c] }); err != nil {
		return err
	}
	if blocksOnly {
		return r.finish()
	}
	live = nil
	if err := r.transact(func(tx *db.DB) error {
		return tx.Exec(ctx, "DELETE FROM public_blob_indices WHERE did = ?", nil, did).Error
	}); err != nil {
		return err
	}
	if err := r.replaceRecords(head, rev); err != nil {
		return err
	}
	return s.db.Transaction(ctx, func(tx *db.DB) error {
		if err := r.mine(tx); err != nil {
			return err
		}
		if err := tx.Save(ctx, &models.PublicBlobIndex{Did: did, Complete: true, Rev: repo.Rev}, nil).Error; err != nil {
			return err
		}
		return tx.Exec(ctx, "DELETE FROM unfinished_imports WHERE did = ?", nil, did).Error
	})
}

// repoTree is the records that a repo is to have.
type repoTree interface {
	Leaves(fn func(key string, c cbor.CID) error) error
	// Record returns a record's value and the TID of when it was written, which
	// is empty for now.
	Record(c cbor.CID) (value []byte, written string, err error)
}

type importTree struct{ *repocore.Import }

func (t importTree) Record(c cbor.CID) ([]byte, string, error) {
	value, err := t.GetBlock(c)
	return value, "", err
}

// headTree is the tree of a stored commit. It takes every tree that cocoon ever
// wrote, also those that a write would repair first.
type headTree struct {
	*repoRows
	store *sqlite_blockstore.SqliteBlockstore
	data  *cbor.CID // nil if there is no commit
}

func (h *headTree) Leaves(fn func(key string, c cbor.CID) error) error {
	if h.data == nil {
		return nil
	}
	var err error
	walkErr := repocore.WalkNodes(h.store, *h.data, nil, func(key string, c cbor.CID) {
		if err == nil {
			err = fn(key, c)
		}
	})
	return errors.Join(walkErr, err)
}

func (h *headTree) Record(c cbor.CID) ([]byte, string, error) {
	var block models.Block
	if err := h.s.db.Raw(h.ctx, "SELECT rev, value FROM blocks WHERE did = ? AND cid = ?", nil, h.did, c.Bytes()).Scan(&block).Error; err != nil {
		return nil, "", err
	}
	if block.Value == nil {
		return nil, "", fmt.Errorf("%w: %s", mst.ErrBlockNotFound, c)
	}
	return block.Value, block.Rev, nil
}

// closeUnfinishedImports closes each repo whose import was interrupted to readers
// and writers, until settleImport has gone back. It runs before the server takes
// requests. Going back can take as long as the import did, so the other accounts
// don't wait for that: accountCleanupRoutine does it. If the import has happened and
// only blocks of the old repo are left, whoever would be sent those waits.
func (s *Server) closeUnfinishedImports(ctx context.Context) error {
	var notes []models.UnfinishedImport
	if err := s.db.Raw(ctx, "SELECT did, switched FROM unfinished_imports", nil).Scan(&notes).Error; err != nil {
		return err
	}
	for _, note := range notes {
		if note.Switched {
			s.oldBlocks.shut(note.Did)
		} else {
			s.repoGates.settle(note.Did, errRepoUnsettled)
		}
	}
	return nil
}

// openRepo lets readers in, whatever kept them out.
func (s *Server) openRepo(did string) {
	s.repoGates.settle(did, nil)
	s.oldBlocks.settle(did, nil)
}

// settleImports finishes or undoes what is left of imports, as far as possible. It
// begins with those that readers wait for.
func (s *Server) settleImports(ctx context.Context) error {
	var dids []string
	if err := s.db.Raw(ctx, "SELECT did FROM unfinished_imports ORDER BY switched DESC, did", nil).Scan(&dids).Error; err != nil {
		return err
	}
	// A repo may also be closed because its note could not be read.
	for _, did := range append(dids, s.repoGates.allBroken()...) {
		unlock, err := s.waitForRepoWrite(ctx, did)
		if err != nil {
			return err
		}
		_, err = s.settleImport(ctx, did)
		unlock()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, errImportTaken) {
			s.logger.Info("another process has taken over an unfinished import", "did", did)
		} else if err != nil {
			s.logger.Error("an unfinished import could not be settled; will try again", "did", did, "error", err)
		}
	}
	return nil
}

// lockRepo takes the write lock for a change to the repo's rows, and first goes
// back if an import was left halfway.
func (s *Server) lockRepo(ctx context.Context, did string) (func(), error) {
	unlock := s.lockRepoWrite(did)
	if s.repoGates.broken(did) {
		if _, err := s.settleImport(ctx, did); err != nil {
			unlock()
			s.logger.Error("an unfinished import could not be settled", "did", did, "error", err)
			return nil, errRepoUnsettled
		}
	}
	return unlock, nil
}

// repoRows changes the rows of did's repo, a few in each transaction. The caller
// holds the repo's write lock.
type repoRows struct {
	s       *Server
	ctx     context.Context
	did     string
	owner   string // in the account's row in unfinished_imports
	root    []byte // the repo's head, as far as this knows
	hurried bool   // no longer waits for checkpoints
}

// mine fails unless this is still who changes the rows, for the head that it knows. It
// returns errImportTaken or errHeadMoved then. It comes first in each transaction that
// changes them. On PostgreSQL it locks both rows, so whoever takes over, and a commit of
// another process, wait until the transaction ends. On SQLite the transaction has the
// lock for all writes already.
func (r *repoRows) mine(tx *db.DB) error {
	lock := ""
	if tx.Client().Name() == "postgres" {
		lock = " FOR UPDATE" // the note first, as a deletion of the account does
	}
	var did, owner string
	if err := tx.Raw(r.ctx, "SELECT n.did FROM unfinished_imports n JOIN repos r ON r.did = n.did WHERE n.did = ? AND n.owner = ? AND r.root IS NOT DISTINCT FROM ?"+lock, nil, r.did, r.owner, r.root).Scan(&did).Error; err != nil || did != "" {
		return err
	}
	if err := tx.Raw(r.ctx, "SELECT owner FROM unfinished_imports WHERE did = ? AND owner = ?", nil, r.did, r.owner).Scan(&owner).Error; err != nil {
		return err
	}
	if owner == "" {
		return errImportTaken
	}
	return errHeadMoved
}

// transact changes some rows, and then leaves the database to others for as long
// as that took: see finishAccountDeletion.
func (r *repoRows) transact(change func(tx *db.DB) error) error {
	if err := r.waitForCheckpoint(); err != nil {
		return err
	}
	start := time.Now()
	if err := r.s.db.Transaction(r.ctx, func(tx *db.DB) error {
		if err := r.mine(tx); err != nil {
			return err
		}
		return change(tx)
	}); err != nil {
		return err
	}
	if r.s.db.Client().Name() == "sqlite" {
		select {
		case <-time.After(time.Since(start)):
		case <-r.ctx.Done():
		}
	}
	return nil
}

// comparedQueries read the blocks that an import compares with its own. The
// comparison here says nothing, but makes SQLite read all of a value.
var comparedQueries = lookups("SELECT value = x'' FROM blocks")

// readAhead reads the blocks that a transaction will compare, so that it finds them in
// the page cache. On a slow disk a transaction that reads 2,000 blocks itself takes
// half a minute, and other writers give up after 10 seconds. Nothing that is read here
// is used, so it may fail or be out of date.
func (r *repoRows) readAhead(blocks []models.Block) error {
	b := newBlockReader(r.ctx, r.s.db, r.did)
	if !b.sqlite() {
		return nil
	}
	if err := r.waitForCheckpoint(); err != nil { // before it reads: that can take minutes
		return err
	}
	cids := make([]cbor.CID, 0, len(blocks))
	for _, block := range blocks {
		if c, err := cbor.ParseCIDBytes(block.Cid); err == nil {
			cids = append(cids, c)
		}
	}
	_ = b.lookUp(comparedQueries, cids, func(*sqliteread.Rows) error { return nil })
	return nil
}

// waitForCheckpoint waits as patientWALPages says.
func (r *repoRows) waitForCheckpoint() error {
	if r.hurried {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.ctx, importCheckpointWait)
	defer cancel()
	err := waitForCheckpoint(ctx, r.s.db)
	if ctx.Err() != nil && r.ctx.Err() == nil {
		r.hurried = true
		r.s.logger.Warn("an import goes on although SQLite's write-ahead log (WAL) has not been copied into the database file: either something has been reading the database for long, or the disk is too slow or failing. Writes may have to wait for the copying", "did", r.did, "waited", importCheckpointWait.String())
		return nil
	}
	return err
}

// rowBatch collects rows until there are enough for a transaction. They have to
// come in the order of the table's key: each transaction writes every page that it
// changes to the disk twice, and in random order that is one or more for each row.
type rowBatch[T any] struct {
	rows  []T
	bytes int
	store func([]T) error
}

func (b *rowBatch[T]) add(row T, bytes int) error {
	b.rows = append(b.rows, row)
	b.bytes += bytes
	if len(b.rows) < importBatchRows && b.bytes < importBatchBytes {
		return nil
	}
	return b.flush()
}

func (b *rowBatch[T]) flush() error {
	if len(b.rows) == 0 {
		return nil
	}
	err := b.store(b.rows)
	clear(b.rows)
	b.rows, b.bytes = b.rows[:0], 0
	return err
}

// keyBytes is how much a row takes besides its value: its key is in the table, in
// the primary key's index and, or most of it, in another one.
func keyBytes(parts ...string) int {
	n := 0
	for _, part := range parts {
		n += len(part)
	}
	return 3 * (n + 16)
}

// addBlocks stores the commit and im's blocks with the rev rev. Those that are
// there already stay as they are, unless their bytes are wrong or an import of another
// process stored them with a later rev, before this one took over.
func (r *repoRows) addBlocks(im *repocore.Import, commit carutil.Block, rev string) error {
	batch := rowBatch[models.Block]{store: func(rows []models.Block) error {
		if err := r.readAhead(rows); err != nil {
			return err
		}
		return r.transact(func(tx *db.DB) error {
			return tx.Client().WithContext(r.ctx).Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "did"}, {Name: "cid"}},
				DoUpdates: clause.AssignmentColumns([]string{"rev", "value"}),
				Where:     clause.Where{Exprs: []clause.Expression{gorm.Expr("blocks.value <> excluded.value OR blocks.rev > excluded.rev")}},
			}).CreateInBatches(rows, 100).Error
		})
	}}
	add := func(b carutil.Block) error {
		return batch.add(models.Block{Did: r.did, Cid: b.CID.Bytes(), Rev: rev, Value: b.Data}, len(b.Data)+keyBytes(r.did, rev)+3*cidBytes)
	}
	if err := add(commit); err != nil {
		return err
	}
	for b := range im.Blocks() {
		if err := add(b); err != nil {
			return err
		}
	}
	return batch.flush()
}

// cidBytes is the size of a CID, and cidChars that of its text.
const (
	cidBytes = 36
	cidChars = 59
)

// removeBlocks removes the blocks that keep doesn't want. When a page of the table
// is almost empty, SQLite reads the ones beside it, which are other accounts', and
// nothing here reads those ahead. So this goes in steps that follow from how long
// that takes.
func (r *repoRows) removeBlocks(keep func(cbor.CID) bool) error {
	var unwanted [][]byte
	if err := r.eachBlock(func(raw []byte) {
		if c, err := cbor.ParseCIDBytes(raw); err != nil || !keep(c) {
			unwanted = append(unwanted, bytes.Clone(raw))
		}
	}); err != nil {
		return err
	}
	if len(unwanted) == 0 {
		return nil
	}
	if _, err := deleteInStepsWith(r.ctx, r.s.db, importBatchRows, r.waitForCheckpoint, func(tx *db.DB, n int) (int64, error) {
		if err := r.mine(tx); err != nil {
			return 0, err
		}
		n = min(n, len(unwanted))
		if err := sqlite_blockstore.New(r.ctx, r.did, tx).DeleteRaw(r.ctx, unwanted[:n]); err != nil {
			return 0, err
		}
		if unwanted = unwanted[n:]; len(unwanted) == 0 {
			return 0, nil // the last step
		}
		return int64(n), nil
	}); err != nil {
		return fmt.Errorf("removing blocks: %w", err)
	}
	return nil
}

// eachBlock calls fn for every stored block, newest first: that is about the order in
// which they are in the table, and a transaction writes every page that it changes.
// cid is only valid until fn returns.
func (r *repoRows) eachBlock(fn func(cid []byte)) error {
	rows, err := r.s.db.Raw(r.ctx, "SELECT cid FROM blocks WHERE did = ? ORDER BY rev DESC", nil, r.did).Rows()
	if err != nil {
		return fmt.Errorf("listing blocks: %w", err)
	}
	defer rows.Close()
	var cid sql.RawBytes
	for rows.Next() {
		if err := rows.Scan(&cid); err != nil {
			return fmt.Errorf("listing blocks: %w", err)
		}
		fn(cid)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("listing blocks: %w", err)
	}
	return nil
}

// replaceRecords makes the records those of tree, and the references to blobs and
// their counts what follows from them. The references get the rev rev.
func (r *repoRows) replaceRecords(tree repoTree, rev string) error {
	if err := r.writeRecords(tree); err != nil {
		return fmt.Errorf("replacing records: %w", err)
	}
	if err := r.writeBlobRefs(rev); err != nil {
		return fmt.Errorf("replacing blob references: %w", err)
	}
	if err := r.countBlobRefs(); err != nil {
		return fmt.Errorf("counting blob references: %w", err)
	}
	return nil
}

// writeRecords makes the records those of tree. A record that is the same in both
// repos keeps its time of creation.
func (r *repoRows) writeRecords(tree repoTree) error {
	// Hashes of the keys and CIDs, since a million keys can take 800 MB. The seed
	// is random, so nobody can make two of them equal, and by chance it happens
	// once in 10 million imports of a million records. The count at the end
	// would tell.
	seed := maphash.MakeSeed()
	type key struct{ nsid, rkey string }
	const stored = 1 // in the hash of the CID: the record is there already
	wanted := map[uint64]uint64{}
	if err := tree.Leaves(func(path string, c cbor.CID) error {
		nsid, rkey, _ := strings.Cut(path, "/")
		wanted[maphash.Comparable(seed, key{nsid, rkey})] = maphash.Comparable(seed, c) &^ stored
		return nil
	}); err != nil {
		return err
	}

	unwanted := rowBatch[key]{store: func(keys []key) error {
		return r.transact(func(tx *db.DB) error {
			for _, k := range keys {
				if err := tx.Exec(r.ctx, "DELETE FROM records WHERE did = ? AND nsid = ? AND rkey = ?", nil, r.did, k.nsid, k.rkey).Error; err != nil {
					return err
				}
			}
			return nil
		})
	}}
	if err := r.eachRecord(func(rec models.Record) error {
		h := maphash.Comparable(seed, key{rec.Nsid, rec.Rkey})
		cid, ok := wanted[h]
		if !ok {
			return unwanted.add(key{rec.Nsid, rec.Rkey}, keyBytes(r.did, rec.Nsid, rec.Rkey)+len(rec.Value))
		}
		if c, err := cbor.ParseCIDString(rec.Cid); err == nil && maphash.Comparable(seed, c)&^stored == cid && cbor.ComputeCID(c.Codec(), rec.Value) == c {
			wanted[h] = cid | stored
		}
		return nil
	}); err != nil {
		return err
	}
	if err := unwanted.flush(); err != nil {
		return err
	}

	clock := atmos.NewTIDClock(0)
	missing := rowBatch[models.Record]{store: func(rows []models.Record) error {
		return r.transact(func(tx *db.DB) error {
			return tx.Client().WithContext(r.ctx).Clauses(clause.OnConflict{
				Columns: []clause.Column{{Name: "did"}, {Name: "nsid"}, {Name: "rkey"}}, UpdateAll: true,
			}).CreateInBatches(rows, 100).Error
		})
	}}
	if err := tree.Leaves(func(path string, c cbor.CID) error {
		nsid, rkey, _ := strings.Cut(path, "/")
		if wanted[maphash.Comparable(seed, key{nsid, rkey})]&stored != 0 {
			return nil
		}
		value, written, err := tree.Record(c)
		if err != nil {
			return err
		}
		if !isValidRev(written) {
			written = clock.Next().String()
		}
		return missing.add(models.Record{
			Did: r.did, CreatedAt: written, Nsid: nsid, Rkey: rkey, Cid: c.String(), Value: value,
		}, keyBytes(r.did, nsid, rkey)+cidChars+len(value))
	}); err != nil {
		return err
	}
	if err := missing.flush(); err != nil {
		return err
	}

	var got int
	if err := r.s.db.Raw(r.ctx, "SELECT COUNT(*) FROM records WHERE did = ?", nil, r.did).Scan(&got).Error; err != nil {
		return err
	}
	if got != len(wanted) {
		return fmt.Errorf("there are %d records, not %d", got, len(wanted))
	}
	return nil
}

// eachRecord calls fn for every stored record. It doesn't keep a read open
// while fn writes: SQLite couldn't reuse its WAL until the end then.
func (r *repoRows) eachRecord(fn func(models.Record) error) error {
	nsid, rkey := "", ""
	for {
		page, err := r.recordsAfter(nsid, rkey)
		if err != nil {
			return fmt.Errorf("reading records: %w", err)
		}
		if len(page) == 0 {
			return nil
		}
		for _, rec := range page {
			if err := fn(rec); err != nil {
				return err
			}
		}
		last := page[len(page)-1]
		nsid, rkey = last.Nsid, last.Rkey
	}
}

const recordsAfterSQL = "SELECT nsid, rkey, cid, value FROM records WHERE did = ? AND (nsid, rkey) > (?, ?) ORDER BY nsid, rkey LIMIT ?"

func (r *repoRows) recordsAfter(nsid, rkey string) (page []models.Record, err error) {
	err = r.inKeyOrder(func(d *db.DB) error {
		rows, err := d.Raw(r.ctx, recordsAfterSQL, nil, r.did, nsid, rkey, importPageRows).Rows()
		if err != nil {
			return err
		}
		defer rows.Close()
		for size := 0; size < importBatchBytes && rows.Next(); {
			rec := models.Record{Did: r.did}
			if err := rows.Scan(&rec.Nsid, &rec.Rkey, &rec.Cid, &rec.Value); err != nil {
				return err
			}
			size += len(rec.Value) + len(rec.Nsid) + len(rec.Rkey)
			page = append(page, rec)
		}
		return rows.Err()
	})
	return page, err
}

// inKeyOrder calls read with a database that takes the rows for recordsAfterSQL
// from the index, in order, and stops at the limit. Postgres does that only if it
// expects many. Before it has analyzed the table it expects few, and would read
// and sort all of the account's records again for each page.
func (r *repoRows) inKeyOrder(read func(d *db.DB) error) error {
	if r.s.db.Client().Name() != "postgres" {
		return read(r.s.db)
	}
	return r.s.db.Transaction(r.ctx, func(tx *db.DB) error {
		if err := tx.Exec(r.ctx, "SET LOCAL enable_sort = off", nil).Error; err != nil {
			return err
		}
		return read(tx)
	})
}

// writeBlobRefs replaces all references to blobs by those of the stored records.
func (r *repoRows) writeBlobRefs(rev string) error {
	for {
		removed := int64(0)
		if err := r.transact(func(tx *db.DB) error {
			res := tx.Exec(r.ctx, "DELETE FROM public_blob_refs WHERE did = ? AND (nsid, rkey, blob_cid) IN (SELECT nsid, rkey, blob_cid FROM public_blob_refs WHERE did = ? LIMIT ?)", nil, r.did, r.did, importBatchRows)
			removed = res.RowsAffected
			return res.Error
		}); err != nil {
			return err
		}
		if removed < int64(importBatchRows) {
			break
		}
	}
	batch := rowBatch[models.PublicBlobRef]{store: func(rows []models.PublicBlobRef) error {
		return r.transact(func(tx *db.DB) error {
			return tx.Client().WithContext(r.ctx).CreateInBatches(rows, 100).Error
		})
	}}
	if err := r.eachRecord(func(rec models.Record) error {
		cids, err := storedBlobCids(rec)
		if err != nil {
			return err
		}
		texts := make([]string, len(cids))
		for i, c := range cids {
			texts[i] = c.String()
		}
		slices.Sort(texts) // the order of the index: see rowBatch
		for _, text := range texts {
			if err := batch.add(models.PublicBlobRef{Did: r.did, Nsid: rec.Nsid, Rkey: rec.Rkey, BlobCid: text, Rev: rev},
				keyBytes(r.did, rec.Nsid, rec.Rkey, rev)+3*cidChars); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return batch.flush()
}

// countBlobRefs sets how often each uploaded blob is referred to.
func (r *repoRows) countBlobRefs() error {
	last := uint(0)
	for {
		var blobs []models.Blob
		if err := r.s.db.Raw(r.ctx, "SELECT id, cid, ref_count FROM blobs WHERE did = ? AND id > ? ORDER BY id LIMIT ?", nil, r.did, last, importPageRows).Scan(&blobs).Error; err != nil {
			return err
		}
		if len(blobs) == 0 {
			return nil
		}
		last = blobs[len(blobs)-1].ID
		texts := make([]string, len(blobs))
		for i, b := range blobs {
			if c, err := cidutil.CastKey(b.Cid); err == nil {
				texts[i] = c.String()
			}
		}
		var counted []struct {
			BlobCid string
			N       int
		}
		if err := r.s.db.Raw(r.ctx, "SELECT blob_cid, COUNT(*) AS n FROM public_blob_refs WHERE did = ? AND blob_cid IN ? GROUP BY blob_cid", nil, r.did, texts).Scan(&counted).Error; err != nil {
			return err
		}
		counts := make(map[string]int, len(counted))
		for _, c := range counted {
			counts[c.BlobCid] = c.N
		}
		if err := r.transact(func(tx *db.DB) error {
			for i, b := range blobs {
				if n := counts[texts[i]]; n != b.RefCount {
					if err := tx.Exec(r.ctx, "UPDATE blobs SET ref_count = ? WHERE id = ?", nil, n, b.ID).Error; err != nil {
						return err
					}
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
}

// finish is the end of an import that has happened. An upload made before it that
// one of its records names is permanent now, as one made after it is: the
// imported records' declared types stand.
func (r *repoRows) finish() error {
	for {
		changed := int64(0)
		if err := r.transact(func(tx *db.DB) error {
			res := tx.Exec(r.ctx, "UPDATE blobs SET untethered = ? WHERE id IN (SELECT id FROM blobs WHERE did = ? AND untethered AND ref_count > 0 LIMIT ?)", nil, false, r.did, importBatchRows)
			changed = res.RowsAffected
			return res.Error
		}); err != nil {
			return fmt.Errorf("keeping uploads: %w", err)
		}
		if changed < int64(importBatchRows) {
			break
		}
	}
	return r.s.db.Exec(r.ctx, "DELETE FROM unfinished_imports WHERE did = ? AND owner = ?", nil, r.did, r.owner).Error
}
