package server

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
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
// firehose events. It is still safest to run with the PDS stopped (a
// concurrent write would race this pass), and a VACUUM may be needed
// afterwards to return SQLite file space to the OS.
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

	results := make([]RepoGcResult, 0, len(opts.Dids))
	for _, did := range opts.Dids {
		results = append(results, s.repoGcOne(ctx, did, opts.DryRun))
	}
	return results, nil
}

func (s *Server) repoGcOne(ctx context.Context, did string, dryRun bool) RepoGcResult {
	res := RepoGcResult{Did: did}

	urepo, err := s.getRepoActorByDid(ctx, did)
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
	live := map[cidutil.Key]struct{}{cidutil.KeyOf(head): {}}
	commit, err := readRepoCommit(bs, head)
	if err != nil {
		res.Err = fmt.Errorf("open repo at head: %w", err)
		return res
	}
	add := func(c cbor.CID) { live[cidutil.KeyOf(c)] = struct{}{} }
	if err := repocore.WalkNodes(bs, commit.Data, add, func(_ string, c cbor.CID) { add(c) }); err != nil {
		res.Err = fmt.Errorf("open repo at head: %w", err)
		return res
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
	res.RemovedBlocks = int64(len(dead))

	if dryRun {
		return res
	}

	if len(dead) > 0 {
		if err := bs.DeleteRaw(ctx, dead); err != nil {
			res.Err = fmt.Errorf("delete garbage blocks: %w", err)
			return res
		}
	}

	return res
}
