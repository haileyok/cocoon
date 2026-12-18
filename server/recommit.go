package server

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jcalabro/atmos/cbor"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/gt"
	"gorm.io/gorm"
)

// RecommitOptions configures RunRecommitMigration.
type RecommitOptions struct {
	// Dids is the set of repos to process.
	Dids []string
	// DryRun reports planned actions without mutating repos or emitting events.
	DryRun bool
	// BlockstoreVariant selects the block store (mirrors the server flag).
	BlockstoreVariant string
	Logger            *slog.Logger
}

// RecommitResult is the per-repo outcome of the migration.
type RecommitResult struct {
	Did         string
	OldRev      string
	NewRev      string
	OldHead     string
	NewHead     string
	Recommitted bool
	Err         error
	// Inactive means firehose announcements are skipped, including in dry-run plans.
	Inactive bool
}

// isValidRev reports whether rev is a syntactically valid TID (13 chars).
func isValidRev(rev string) bool {
	_, err := atmos.ParseTID(rev)
	return err == nil
}

// RunRecommitMigration re-mints valid revs for repos whose stored rev is not a
// valid TID, and announces each active repo's current head to the firehose.
//
// For every did it re-commits when the rev is invalid (a fresh signed commit
// with a current 13-char TID rev and new head). For active repos it then emits
// #sync (head announcement), #identity (handle refresh), and #account so relays
// observe the repo's authoritative state. Re-committing is silent on the commit
// stream; #sync is the spec's frame for out-of-band state changes.
// Inactive and taken-down repos are repaired locally without emitting events.
//
// IMPORTANT: the PDS must be stopped. The locks that let only one write at a
// time change a repo are in its memory, and this takes none of them.
func RunRecommitMigration(ctx context.Context, gdb *gorm.DB, opts RecommitOptions) ([]RecommitResult, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	dbw := db.NewDB(gdb)
	persister, err := NewDbPersister(gdb, 0)
	if err != nil {
		return nil, fmt.Errorf("init event persister: %w", err)
	}

	var bsv BlockstoreVariant = BlockstoreVariantSqlite
	if opts.BlockstoreVariant != "" {
		bsv = MustReturnBlockstoreVariant(opts.BlockstoreVariant)
	}

	s := &Server{
		db:           dbw,
		logger:       logger,
		evtman:       firehose.NewEventManager(persister),
		evtpersister: persister,
		config:       &config{BlockstoreVariant: bsv},
	}
	s.repoman = NewRepoMan(s)
	if !opts.DryRun {
		// The new head hides who stored the old one from migrateSinceFloor, so
		// recommitOne sets this column itself. It may run before any server.
		if err := gdb.WithContext(ctx).AutoMigrate(&models.Repo{}, &models.RecentBlocks{}); err != nil {
			return nil, fmt.Errorf("migrating repos: %w", err)
		}
	}

	results := make([]RecommitResult, 0, len(opts.Dids))
	for _, did := range opts.Dids {
		results = append(results, s.recommitOne(ctx, did, opts.DryRun))
	}
	return results, nil
}

func (s *Server) recommitOne(ctx context.Context, did string, dryRun bool) RecommitResult {
	res := RecommitResult{Did: did}

	if !dryRun {
		if err := s.unpackRecentBlocks(ctx, s.db, did); err != nil {
			res.Err = fmt.Errorf("moving the recent blocks: %w", err)
			return res
		}
	}
	urepo, err := s.storedAccount(ctx, did)
	if err != nil {
		res.Err = err
		return res
	}
	res.OldRev = urepo.Repo.Rev
	res.NewRev = urepo.Repo.Rev
	// Active currently covers deactivation; takedowns must also stay private.
	res.Inactive = !urepo.Active() || urepo.TakenDown()

	head, err := cbor.ParseCIDBytes(urepo.Repo.Root)
	if err != nil {
		res.Err = fmt.Errorf("stored root is not a valid cid: %w", err)
		return res
	}
	res.OldHead = head.String()
	res.NewHead = head.String()

	needsRecommit := !isValidRev(urepo.Repo.Rev)

	if dryRun {
		res.Recommitted = needsRecommit
		return res
	}

	if needsRecommit {
		newHead, newRev, err := s.recommitRepo(ctx, urepo.Repo, head)
		if err != nil {
			res.Err = err
			return res
		}
		if err := s.db.Exec(ctx, "UPDATE repos SET since_floor = rev WHERE did = ?", nil, did).Error; err != nil {
			res.Err = fmt.Errorf("setting the repo's since_floor: %w", err)
			return res
		}
		head = newHead
		res.NewHead = newHead.String()
		res.NewRev = newRev
		res.Recommitted = true
	}

	if res.Inactive {
		return res
	}

	if err := s.emitRepoSync(ctx, did, res.NewRev, head); err != nil {
		res.Err = fmt.Errorf("emit #sync: %w", err)
		return res
	}

	now := httpclient.FormatISO8601(time.Now())
	handle := urepo.Actor.Handle
	s.evtman.AddEvent(ctx, &firehose.Event{
		RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{
			DID:    did,
			Handle: gt.Some(handle),
			Time:   now,
		},
	})
	s.evtman.AddEvent(ctx, &firehose.Event{
		RepoAccount: &comatproto.SyncSubscribeRepos_Account{
			Active: true,
			DID:    did,
			Time:   now,
		},
	})

	return res
}

// recommitRepo re-signs a repo's current MST under a fresh TID rev, persists the
// new head, and returns it. The block store and signing key are unchanged; only
// the commit (and therefore the rev and head CID) is new.
func (s *Server) recommitRepo(ctx context.Context, repo models.Repo, head cbor.CID) (cbor.CID, string, error) {
	// The commit is stored with its own rev, so sign it before writing it.
	bs := recording_blockstore.New(sqlite_blockstore.NewReadOnly(ctx, repo.Did, s.db))

	r, err := openRepo(bs, head, repo.Did)
	if needsRepair(err) {
		// The repair writes a new commit with a fresh rev, which is what
		// recommit is for; the caller emits #sync. Offline: a repair that
		// drops records is left to the running PDS (errRepairNeedsServer).
		return s.repairRepoHead(ctx, repo, repairOpts{offline: true})
	}
	if err != nil {
		return cbor.CID{}, "", fmt.Errorf("open repo: %w", err)
	}
	// Reset the clock so the next rev is minted from the current wall clock,
	// independent of the (invalid) stored rev.
	r.clock = atmos.NewTIDClock(0)

	newHead, newRev, err := commitRepo(bs, r, repo.SigningKey)
	if err != nil {
		return cbor.CID{}, "", fmt.Errorf("commit repo: %w", err)
	}
	if !isValidRev(newRev) {
		return cbor.CID{}, "", fmt.Errorf("minted rev %q is not a valid TID", newRev)
	}

	if err := s.db.Transaction(ctx, func(tx *db.DB) error {
		// written_rev stays as it is: there may be no such column yet. The next start
		// looks at the account once more.
		n, err := tx.Do(ctx, "UPDATE repos SET root = ?, rev = ? WHERE did = ? AND root = ?", newHead.Bytes(), newRev, repo.Did, head.Bytes())
		if err != nil {
			return fmt.Errorf("update repo head: %w", err)
		}
		if n != 1 {
			return errHeadMoved
		}
		return sqlite_blockstore.New(ctx, repo.Did, tx).AtRev(newRev).PutMany(bs.GetWriteLog())
	}); err != nil {
		return cbor.CID{}, "", fmt.Errorf("store commit: %w", err)
	}

	return newHead, newRev, nil
}
