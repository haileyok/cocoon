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
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
)

// errRepairConflict means the repo head moved while a repair was prepared.
var errRepairConflict = errors.New("repository changed during repair")

// errRepairNeedsServer refuses, offline, a repair that would drop records:
// releasing their blobs may need S3 deletes, which only the running PDS
// queues. The running PDS repairs the head on the next write.
var errRepairNeedsServer = errors.New("repair drops records with invalid keys; it runs on the next write to the running PDS")

// repairOpts says how a repair is run.
type repairOpts struct {
	// announce emits #sync for the new head, in the same transaction as the
	// head move when the server has an event persister.
	announce bool
	// offline is the recommit migration: no S3 delete queue, so a repair
	// that would drop records is refused (errRepairNeedsServer).
	offline bool
}

// repairRepoHead replaces a stored tree atmos refuses to load with the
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
// With opts.announce, the #sync for the new head is persisted in the same
// transaction as the head move (persistWith), as applyWrites does for
// #commit: if the event cannot be stored, the head does not move.
func (s *Server) repairRepoHead(ctx context.Context, repo models.Repo, opts repairOpts) (cbor.CID, string, error) {
	logger := s.logger.With("name", "repairRepoHead", "did", repo.Did)
	head, err := cbor.ParseCIDBytes(repo.Root)
	if err != nil {
		return cbor.CID{}, "", err
	}
	dbs := sqlite_blockstore.NewReadOnly(ctx, repo.Did, s.db)
	commit, err := readRepoCommit(dbs, head)
	if err != nil {
		return cbor.CID{}, "", err
	}
	check, err := repocore.CheckTree(dbs, commit.Data)
	if err != nil {
		return cbor.CID{}, "", fmt.Errorf("reading tree to repair: %w", err)
	}
	if !check.NeedsRepair() {
		return cbor.CID{}, "", fmt.Errorf("repository tree fails to load but has no known repairable problem")
	}
	if err := check.Repairable(); err != nil {
		logger.Warn("repository tree cannot be repaired", "problems", strings.Join(check.Problems(), ", "), "error", err)
		return cbor.CID{}, "", err
	}
	keep, drop := check.Split()
	if len(drop) > 0 && opts.offline {
		logger.Warn("not repairing offline: the repair drops records", "problems", strings.Join(check.Problems(), ", "), "dropped", len(drop))
		return cbor.CID{}, "", errRepairNeedsServer
	}

	bs := recording_blockstore.New(dbs)
	tree, err := repocore.RebuildTree(bs, keep)
	if err != nil {
		return cbor.CID{}, "", err
	}
	// The new rev must follow both the commit's rev and the database's.
	floor := commit.Rev
	if isValidRev(repo.Rev) && (!isValidRev(floor) || repo.Rev > floor) {
		floor = repo.Rev
	}
	r := &openedRepo{did: repo.Did, tree: tree, clock: repocore.ClockFor(floor)}
	newHead, rev, err := commitRepo(bs, r, repo.SigningKey)
	if err != nil {
		return cbor.CID{}, "", err
	}
	if isValidRev(repo.Rev) && rev <= repo.Rev {
		return cbor.CID{}, "", fmt.Errorf("repair revision cannot advance beyond %s", repo.Rev)
	}
	// The repaired tree must load strictly and hold exactly the kept leaves.
	if err := verifyRepairedTree(bs, r.data, keep); err != nil {
		return cbor.CID{}, "", err
	}

	entries := make([]models.Record, 0, len(drop))
	for _, l := range drop {
		i := strings.LastIndex(l.Key, "/")
		nsid, rkey := "", l.Key
		if i >= 0 {
			nsid, rkey = l.Key[:i], l.Key[i+1:]
		}
		var old models.Record
		if err := s.db.Raw(ctx, "SELECT value FROM records WHERE did = ? AND nsid = ? AND rkey = ?", nil, repo.Did, nsid, rkey).Scan(&old).Error; err != nil {
			return cbor.CID{}, "", err
		}
		// Cid "" makes indexRecords delete the row, as for a delete op.
		entries = append(entries, models.Record{Did: repo.Did, Nsid: nsid, Rkey: rkey, Value: old.Value})
		logger.Warn("dropping record with an invalid MST key from repository", "key", l.Key, "cid", l.Value.String())
	}

	var s3Deletes []cidutil.Key
	write := func(tx *db.DB) error {
		persisted := sqlite_blockstore.New(ctx, repo.Did, tx)
		for _, b := range bs.GetWriteLog() {
			if err := persisted.PutBlock(b.CID, b.Data); err != nil {
				return err
			}
		}
		if len(entries) > 0 {
			var err error
			if _, s3Deletes, _, err = indexRecords(ctx, tx, repo.Did, rev, entries); err != nil {
				return err
			}
		}
		res := tx.Exec(ctx, "UPDATE repos SET root = ?, rev = ? WHERE did = ? AND root = ?", nil, newHead.Bytes(), rev, repo.Did, repo.Root)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return errRepairConflict
		}
		return syncPublicBlobIndexRev(ctx, tx, repo.Did)
	}
	announced := false
	switch {
	case opts.announce && s.evtpersister != nil:
		commitBlock, berr := bs.GetBlock(newHead)
		if berr != nil {
			return cbor.CID{}, "", berr
		}
		car, cerr := syncCar(newHead, commitBlock)
		if cerr != nil {
			return cbor.CID{}, "", cerr
		}
		evt := &firehose.Event{RepoSync: &comatproto.SyncSubscribeRepos_Sync{
			DID: repo.Did, Rev: rev, Blocks: car, Time: time.Now().Format(time.RFC3339Nano),
		}}
		err = s.evtpersister.persistWith(ctx, evt, write)
		announced = err == nil
	default:
		err = s.db.Transaction(ctx, write)
	}
	if err != nil {
		return cbor.CID{}, "", err
	}
	if opts.announce && !announced && s.evtman != nil {
		// No persister (not the running PDS): announce after the fact.
		if err := s.emitRepoSync(ctx, repo.Did, rev, newHead); err != nil {
			return cbor.CID{}, "", fmt.Errorf("emit #sync after repair: %w", err)
		}
	}
	s.queueS3Deletes(repo.Did, s3Deletes)
	logger.Warn("repaired repository tree atmos could not load",
		"problems", strings.Join(check.Problems(), ", "), "dropped", len(drop),
		"old_head", head.String(), "new_head", newHead.String(), "rev", rev)
	return newHead, rev, nil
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

// repairAndAnnounce repairs did's head for a write, announcing the new
// head with #sync if the account is visible, so relays take the new tree
// without inverting a commit against the old one.
func (s *Server) repairAndAnnounce(ctx context.Context, repo models.Repo) (cbor.CID, string, error) {
	return s.repairRepoHead(ctx, repo, repairOpts{announce: repo.Active() && !repo.TakenDown()})
}

// needsRepair reports whether err is atmos refusing a stored tree's shape
// (not, say, a missing block).
func needsRepair(err error) bool {
	return errors.Is(err, mst.ErrInvalidTree)
}
