package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	"gorm.io/gorm"
)

// RepoGcOptions configures RunRepoGcMigration.
type RepoGcOptions struct {
	// Dids is the set of repos to process.
	Dids []string
	// DryRun reports planned deletions without removing any blocks.
	DryRun bool
	// BlockstoreVariant selects the block store (mirrors the server flag).
	BlockstoreVariant string
	Logger            *slog.Logger
}

// RepoGcResult is the per-repo outcome of the migration.
type RepoGcResult struct {
	Did           string
	Head          string
	TotalBlocks   int64
	LiveBlocks    int64
	RemovedBlocks int64
	Err           error
}

// LeftAlone tells whether the repo is as it was because a running server changed it at the
// same time.
func (r RepoGcResult) LeftAlone() bool { return errors.Is(r.Err, errHeadMoved) }

// RunRepoGcMigration removes blocks that are unreachable from a repo's
// current head commit: superseded MST nodes, blocks of deleted or
// overwritten records, and historical commit objects — the strata
// accumulated before commits started deleting their removedCids.
//
// For each did it walks the MST at the current root, collecting every
// reachable block CID (the commit block, all MST nodes, all record blocks),
// then deletes every other block row for that did.
//
// The repo itself is never mutated: no new commit, no re-signing, no
// firehose events. The exception is one whose recent blocks are damaged, which
// can't be read before it has a new commit (see rebuildRepo). If a running server changes
// the repo meanwhile, this leaves it alone, and LeftAlone tells that of Err. A VACUUM may be
// needed afterwards to return SQLite file space to the OS.
func RunRepoGcMigration(ctx context.Context, gdb *gorm.DB, opts RepoGcOptions) ([]RepoGcResult, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	dbw := db.NewDB(gdb)

	var bsv BlockstoreVariant = BlockstoreVariantSqlite
	if opts.BlockstoreVariant != "" {
		bsv = MustReturnBlockstoreVariant(opts.BlockstoreVariant)
	}

	s := &Server{
		db:     dbw,
		logger: logger,
		config: &config{BlockstoreVariant: bsv},
	}
	s.repoman = NewRepoMan(s)
	if !opts.DryRun {
		persister, err := NewDbPersister(gdb, 0)
		if err != nil {
			return nil, fmt.Errorf("init event persister: %w", err)
		}
		s.evtpersister = persister
	}

	// It may run before any server of this version.
	if err := gdb.WithContext(ctx).AutoMigrate(&models.RecentBlocks{}); err != nil {
		return nil, fmt.Errorf("migrating the recent blocks: %w", err)
	}

	results := make([]RepoGcResult, 0, len(opts.Dids))
	for _, did := range opts.Dids {
		results = append(results, s.repoGcOne(ctx, did, opts.DryRun))
	}
	return results, nil
}

func (s *Server) repoGcOne(ctx context.Context, did string, dryRun bool) RepoGcResult {
	res := RepoGcResult{Did: did}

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

	head, err := cbor.ParseCIDBytes(urepo.Repo.Root)
	if err != nil {
		res.Err = fmt.Errorf("stored root is not a valid cid: %w", err)
		return res
	}
	res.Head = head.String()

	// Collect every block CID reachable from the head commit: the commit
	// block itself, all MST node blocks, and all record blocks. Keys compare
	// rows by their exact bytes, as go-cid did.
	bs := s.getBlockstore(ctx, did)
	reachable, err := repocore.Reachable(bs, head)
	if errors.Is(err, mst.ErrBlockNotFound) && s.repoman.headMoved(ctx, urepo.Repo) {
		res.Err = errHeadMoved
		return res
	}
	if err != nil {
		res.Err = fmt.Errorf("open repo at head: %w", err)
		return res
	}
	live := make(map[cidutil.Key]struct{}, len(reachable))
	for c := range reachable {
		live[cidutil.KeyOf(c)] = struct{}{}
	}

	res.LiveBlocks = int64(len(live))

	// Load and validate every block row BEFORE any accounting or the dry-run
	// return, so dry-run and --confirm observe identical corruption behavior
	// and the removal count comes from actual rows, not a subtraction that
	// assumes every live CID has a row.
	var rows []models.Block
	if err := s.db.Client().Table("blocks").Where("did = ?", did).Find(&rows).Error; err != nil {
		res.Err = fmt.Errorf("load blocks: %w", err)
		return res
	}
	var dead [][]byte
	for _, row := range rows {
		c, err := cidutil.CastKey(row.Cid)
		if err != nil {
			// A row whose cid column cannot even be parsed signals real
			// corruption; fail this repo's pass rather than guessing at a
			// deletion key.
			res.Err = fmt.Errorf("unparseable block cid row for did %s: %w", did, err)
			return res
		}
		if _, ok := live[c]; !ok {
			dead = append(dead, row.Cid)
		}
	}
	res.TotalBlocks = int64(len(rows))
	if dryRun {
		// Those that aren't in blocks yet are all live.
		recent, err := s.recentBlocks(ctx, did)
		if err == nil {
			err = s.checkAfter(ctx, s.db, did, recent)
		}
		if err != nil {
			res.Err = fmt.Errorf("load the recent blocks: %w", err)
			return res
		}
		held := map[string]bool{}
		for _, row := range rows {
			held[string(row.Cid)] = true
		}
		for _, e := range recent.Entries {
			if raw := string(e.CID.Bytes()); !held[raw] {
				held[raw] = true
				res.TotalBlocks++
			}
		}
	}
	res.RemovedBlocks = int64(len(dead))

	if dryRun {
		return res
	}

	// Before the server has run once there may be no counts and no imports yet.
	counted := s.db.Client().Migrator().HasColumn(&models.Repo{}, "checked_rev")
	imports := s.db.Client().Migrator().HasTable(&models.UnfinishedImport{})
	if err := s.db.Transaction(ctx, func(tx *db.DB) error {
		// Dead is what the head that was read doesn't lead to. PostgreSQL has a commit of
		// a running server wait here for the end of this, as the row changes.
		set := "root = root"
		if counted {
			// A record that became part of the repo again while such a block of it
			// was stored counts as linked twice. The next write counts anew.
			set = "checked_rev = ''"
		}
		n, err := tx.Do(ctx, "UPDATE repos SET "+set+" WHERE did = ? AND root = ?", did, urepo.Repo.Root)
		if err != nil {
			return err
		}
		if n != 1 {
			return errHeadMoved
		}
		if imports {
			// No head leads to the blocks of an import that isn't done.
			var importing int64
			if err := tx.Raw(ctx, "SELECT COUNT(*) FROM unfinished_imports WHERE did = ? AND NOT switched", nil, did).Scan(&importing).Error; err != nil {
				return err
			}
			if importing > 0 {
				return fmt.Errorf("%w: it is importing one, or has to undo that first", errHeadMoved)
			}
		}
		return sqlite_blockstore.New(ctx, did, tx).DeleteRaw(ctx, dead)
	}); err != nil {
		res.RemovedBlocks = 0
		if res.Err = err; !res.LeftAlone() {
			res.Err = fmt.Errorf("delete garbage blocks: %w", err)
		}
	}
	return res
}
