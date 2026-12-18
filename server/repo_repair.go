package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
)

// errRepairConflict means the repo head moved while a repair was prepared.
var errRepairConflict = fmt.Errorf("%w, while it was repaired", errHeadMoved)

// errRepairNeedsServer refuses, offline, a repair that would drop records:
// releasing their blobs may need S3 deletes, which only the running PDS
// queues. The running PDS repairs the head on the next write.
var errRepairNeedsServer = errors.New("repair drops records with invalid keys; it runs on the next write to the running PDS")

// repairOpts says how a repair is run.
type repairOpts struct {
	// offline is the recommit migration: no S3 delete queue, so a repair
	// that would drop records is refused (errRepairNeedsServer).
	offline bool
}

// repoRepair is a repair prepared in memory; nothing is stored until store.
type repoRepair struct {
	// repo is the repaired tree, opened at the repair's commit.
	repo *openedRepo
	// dbs reads the repo's stored blocks and holds the repair's blocks in
	// memory. A write that follows the repair reads through it.
	dbs     *sqlite_blockstore.SqliteBlockstore
	oldHead cbor.CID
	head    cbor.CID
	rev     string
	// blocks are the repair's new blocks; commit is the signed commit's.
	blocks   []recording_blockstore.Block
	commit   []byte
	drop     []repocore.Leaf
	problems string
}

// prepareRepoRepair stages the replacement of a tree atmos refuses with the
// canonical tree of the same records, in a new commit. cocoon before atmos
// (indigo) could write three such trees; repocore.TreeCheck describes them.
//
//   - An untrimmed root or a non-maximal key prefix: the repaired tree has
//     exactly the stored leaves, key and CID.
//   - Invalid keys (eg "bad coll/k1"): atmos cannot hold them, so they are
//     dropped, each logged at WARN, and their records index rows deleted
//     through indexRecords, the accounting a normal delete uses, so blob
//     reference counts stay exact.
//
// No block is deleted: the old nodes, the old commit and dropped records'
// blocks are left for the repo GC migration, so nothing still reachable can
// be freed here. The caller holds the repo write lock, or runs with the PDS
// stopped (the recommit migration).
//
// Nothing is stored here. The repair's blocks stay in memory, in a read-only
// store of its own (repair.dbs), until store saves them in the caller's
// transaction. A write that follows reads the repaired tree through
// repair.dbs but records its own blocks, so its diff and #commit CAR start
// at the repaired tree.
func (s *Server) prepareRepoRepair(ctx context.Context, repo models.Repo, opts repairOpts) (*repoRepair, error) {
	logger := s.logger.With("name", "prepareRepoRepair", "did", repo.Did)
	head, err := cbor.ParseCIDBytes(repo.Root)
	if err != nil {
		return nil, err
	}
	// Read-only: puts stay in memory, so nothing reaches the database before
	// store runs in the caller's transaction.
	dbs := sqlite_blockstore.NewReadOnly(ctx, repo.Did, s.db)
	commit, err := readRepoCommit(dbs, head)
	if err != nil {
		return nil, err
	}
	check, err := repocore.CheckTree(dbs, commit.Data)
	if err != nil {
		return nil, fmt.Errorf("reading tree to repair: %w", err)
	}
	if !check.NeedsRepair() {
		return nil, fmt.Errorf("repository tree fails to load but has no known repairable problem")
	}
	if err := check.Repairable(); err != nil {
		logger.Warn("repository tree cannot be repaired", "problems", strings.Join(check.Problems(), ", "), "error", err)
		return nil, err
	}
	keep, drop := check.Split()
	if len(drop) > 0 && opts.offline {
		logger.Warn("not repairing offline: the repair drops records", "problems", strings.Join(check.Problems(), ", "), "dropped", len(drop))
		return nil, errRepairNeedsServer
	}

	bs := recording_blockstore.New(dbs)
	tree, err := repocore.RebuildTree(bs, keep)
	if err != nil {
		return nil, err
	}
	// The new rev must follow both the commit's rev and the database's.
	floor := commit.Rev
	if isValidRev(repo.Rev) && (!isValidRev(floor) || repo.Rev > floor) {
		floor = repo.Rev
	}
	r := &openedRepo{did: repo.Did, tree: tree, clock: repocore.ClockFor(floor)}
	newHead, rev, err := commitRepo(bs, r, repo.SigningKey)
	if err != nil {
		return nil, err
	}
	if isValidRev(repo.Rev) && rev <= repo.Rev {
		return nil, fmt.Errorf("repair revision cannot advance beyond %s", repo.Rev)
	}
	// The repaired tree must load strictly and hold exactly the kept leaves.
	if err := verifyRepairedTree(bs, r.data, keep); err != nil {
		return nil, err
	}

	commitBlock, err := bs.GetBlock(newHead)
	if err != nil {
		return nil, err
	}
	return &repoRepair{
		repo: r, dbs: dbs, oldHead: head, head: newHead, rev: rev,
		blocks: bs.GetWriteLog(), commit: commitBlock, drop: drop, problems: strings.Join(check.Problems(), ", "),
	}, nil
}

// syncEvent is the #sync announcing the repaired head, for a visible
// account: relays take the new tree from it rather than inverting a #commit
// against the old one. Store it in the transaction that stores the repair.
func (r *repoRepair) syncEvent() (*firehose.Event, error) {
	car, err := syncCar(r.head, r.commit)
	if err != nil {
		return nil, err
	}
	return &firehose.Event{RepoSync: &comatproto.SyncSubscribeRepos_Sync{
		DID: r.repo.did, Rev: r.rev, Blocks: car, Time: httpclient.FormatISO8601(time.Now()),
	}}, nil
}

func (r *repoRepair) deletes() []models.Record {
	entries := make([]models.Record, 0, len(r.drop))
	for _, l := range r.drop {
		i := strings.LastIndex(l.Key, "/")
		nsid, rkey := "", l.Key
		if i >= 0 {
			nsid, rkey = l.Key[:i], l.Key[i+1:]
		}
		// indexRecords reads the old value in the write transaction.
		entries = append(entries, models.Record{Did: r.repo.did, Nsid: nsid, Rkey: rkey})
	}
	return entries
}

// store saves the repair's blocks and moves the head to its commit, in tx,
// if the head is still the one the repair was prepared from; otherwise it
// returns errRepairConflict. A write committed in the same transaction then
// moves the head on to its own commit.
func (r *repoRepair) store(ctx context.Context, tx *db.DB) error {
	res := tx.Exec(ctx, "UPDATE repos SET root = ?, rev = ?, written_rev = ? WHERE did = ? AND root = ?", nil, r.head.Bytes(), r.rev, r.rev, r.repo.did, r.oldHead.Bytes())
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return errRepairConflict
	}
	return sqlite_blockstore.New(ctx, r.repo.did, tx).AtRev(r.rev).PutMany(r.blocks)
}

// logRepair logs a repair once it is committed.
func (s *Server) logRepair(r *repoRepair) {
	logger := s.logger.With("name", "logRepair", "did", r.repo.did)
	for _, l := range r.drop {
		logger.Warn("dropping record with an invalid MST key from repository", "key", l.Key, "cid", l.Value.String())
	}
	logger.Warn("repaired repository tree atmos could not load",
		"problems", r.problems, "dropped", len(r.drop),
		"old_head", r.oldHead.String(), "new_head", r.head.String(), "rev", r.rev)
}

// repairRepoHead commits a repair on its own, for the recommit migration.
// It stores no event: the migration announces the new head itself. A write
// repairs through applyWrites instead, which commits the repair with it.
func (s *Server) repairRepoHead(ctx context.Context, repo models.Repo, opts repairOpts) (cbor.CID, string, error) {
	repair, err := s.prepareRepoRepair(ctx, repo, opts)
	if err != nil {
		return cbor.CID{}, "", err
	}
	var s3Deletes []cidutil.Key
	write := func(tx *db.DB) error {
		if err := repair.store(ctx, tx); err != nil {
			return err
		}
		if len(repair.drop) > 0 {
			var err error
			if s3Deletes, _, err = indexRecords(ctx, tx, repo.Did, repair.rev, nil, repair.deletes(), nil); err != nil {
				return err
			}
		}
		return syncPublicBlobIndexRev(ctx, tx, repo.Did)
	}
	if err := s.db.Transaction(ctx, write); err != nil {
		return cbor.CID{}, "", err
	}
	s.queueS3Deletes(repo.Did, s3Deletes)
	s.logRepair(repair)
	return repair.head, repair.rev, nil
}

// verifyRepairedTree loads the tree at data the strict way and checks it
// holds exactly want, in order.
func verifyRepairedTree(store mst.BlockStore, data cbor.CID, want []repocore.Leaf) error {
	tree := mst.LoadTree(store, data)
	if err := tree.LoadAll(); err != nil {
		return fmt.Errorf("repaired tree does not load: %w", err)
	}
	i := 0
	err := tree.Walk(func(key string, val cbor.CID) error {
		if i >= len(want) || want[i].Key != key || want[i].Value != val {
			return fmt.Errorf("repaired tree differs at %q", key)
		}
		i++
		return nil
	})
	if err != nil {
		return err
	}
	if i != len(want) {
		return fmt.Errorf("repaired tree holds %d of %d leaves", i, len(want))
	}
	return nil
}

// needsRepair reports whether err is atmos refusing a stored tree's shape
// (not, say, a missing block).
func needsRepair(err error) bool {
	return errors.Is(err, mst.ErrInvalidTree)
}
