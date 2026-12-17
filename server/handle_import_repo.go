package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/mst"
	"github.com/labstack/echo/v4"
)

// importRepoMaxBodyBytes caps the size of an imported repo CAR. Records-only
// CARs are typically tens of MB even for very large accounts, so 100 MB has
// generous headroom while preventing an authenticated user from ballooning
// the process heap with an unbounded read.
const importRepoMaxBodyBytes = 100 << 20

func (s *Server) handleRepoImportRepo(e echo.Context) error {
	ctx := e.Request().Context()

	urepo := e.Get("repo").(*models.RepoActor)
	if urepo.Repo.TakenDown() {
		return helpers.InputError(e, to.StringPtr("AccountTakedown"))
	}
	if _, err := xrpc.CheckEncoding(e.Request(), "application/vnd.ipld.car"); err != nil {
		return xrpc.Write(e, err)
	}
	if e.Request().ContentLength > importRepoMaxBodyBytes {
		return refuseImport(e, errImportTooLarge)
	}

	unlock, err := s.imports.accounts.lock(ctx, urepo.Repo.Did)
	if err != nil {
		return xrpc.Write(e, err)
	}
	defer unlock()
	if _, err := s.importTarget(ctx, urepo); err != nil {
		return refuseImport(e, err)
	}
	car, err := s.imports.receive(e.Response(), e.Request().Body)
	if err != nil {
		return refuseImport(e, err)
	}
	defer car.Close()

	done, err := s.imports.waitForTurn(ctx)
	if err != nil {
		return xrpc.Write(e, err)
	}
	defer done()
	if _, err := s.importTarget(ctx, urepo); err != nil {
		return xrpc.Write(e, err)
	}
	body, err := car.bytes()
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("reading back a received repository: %w", err))
	}
	car.Close()
	if err := s.importRepo(ctx, urepo, body); err != nil {
		return xrpc.Write(e, err)
	}
	return e.NoContent(http.StatusOK)
}

// importRepo replaces the repo of urepo, as it was when its owner asked for
// that, by the one in a CAR.
func (s *Server) importRepo(ctx context.Context, urepo *models.RepoActor, b []byte) error {
	logger := s.logger.With("name", "handleImportRepo")
	r, importedBlocks, records, sourceRev, err := readRepoImport(ctx, b, urepo.Repo.Did)
	if errors.Is(err, repocore.ErrRootCount) {
		return xrpc.ErrInvalidRequest(err.Error())
	} else if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		logger.Error("invalid repository import", "error", err)
		return errInvalidImport
	}
	// Match Indigo's relay drift tolerance. Adopting an arbitrarily future
	// clock can make the repository uneditable once its timestamp is exhausted.
	if atmos.TID(sourceRev).Time().After(time.Now().Add(5 * time.Minute)) {
		return errInvalidImport
	}
	// Replacing an existing repository must not move its revision backwards,
	// including when either side has commits ahead of the local wall clock.
	// Malformed legacy revisions are not ordering boundaries.
	floor := sourceRev
	if isValidRev(urepo.Rev) {
		floor = max(floor, urepo.Rev)
	}
	r.clock = repocore.ClockFor(floor)
	// Work out the blob references before taking any lock.
	refs := make(map[cidutil.Key]int)
	var blobRefs []models.PublicBlobRef
	for _, record := range records {
		cids, err := storedBlobCids(record)
		if err != nil {
			return errInvalidImport
		}
		for _, c := range cids {
			refs[c]++
			blobRefs = append(blobRefs, models.PublicBlobRef{Did: record.Did, Nsid: record.Nsid, Rkey: record.Rkey, BlobCid: c.String()})
		}
	}

	// This holds up all other imports. Another holder may take long, such as an
	// upload to S3, which has no time limit, so wait no longer than the client.
	unlock, err := s.repoWriteLocks.lock(ctx, urepo.Repo.Did)
	if err != nil {
		return err
	}
	defer unlock()
	// Anything may have changed while this waited.
	if urepo, err = s.importTarget(ctx, urepo); err != nil {
		return err
	}
	// Preserve Cocoon's policy of re-signing with the destination key. The
	// blocks are stored with the rev of this commit, so sign it first.
	signed := recording_blockstore.New(mst.NewMemBlockStore())
	root, rev, err := commitRepo(signed, r, urepo.Repo.SigningKey)
	if err != nil {
		return fmt.Errorf("signing an imported repository: %w", err)
	}
	if rev <= floor {
		return fmt.Errorf("the revision of an import cannot advance beyond %s", floor)
	}
	err = s.db.Transaction(ctx, func(tx *db.DB) error {
		bs := sqlite_blockstore.New(ctx, urepo.Repo.Did, tx).AtRev(rev)
		if err := tx.Exec(ctx, "DELETE FROM records WHERE did = ?", nil, urepo.Repo.Did).Error; err != nil {
			return err
		}
		if err := tx.Exec(ctx, "DELETE FROM blocks WHERE did = ?", nil, urepo.Repo.Did).Error; err != nil {
			return err
		}
		// On SQLite every other write waits for this transaction, so write
		// rows in batches.
		if err := bs.PutMany(importedBlocks); err != nil {
			return err
		}
		if err := bs.PutMany(signed.GetWriteLog()); err != nil {
			return err
		}
		if len(records) > 0 {
			if err := tx.Client().WithContext(ctx).CreateInBatches(&records, 100).Error; err != nil {
				return err
			}
		}
		// Import replaces public references and their completeness marker in
		// the same transaction as records/root/counts, under the repository lock.
		if err := tx.Exec(ctx, "DELETE FROM public_blob_refs WHERE did = ?", nil, urepo.Repo.Did).Error; err != nil {
			return err
		}
		if len(blobRefs) > 0 {
			for i := range blobRefs {
				blobRefs[i].Rev = rev
			}
			if err := tx.Client().WithContext(ctx).CreateInBatches(&blobRefs, 100).Error; err != nil {
				return err
			}
		}
		if err := tx.Save(ctx, &models.PublicBlobIndex{Did: urepo.Repo.Did, Complete: true}, nil).Error; err != nil {
			return err
		}
		if err := tx.Exec(ctx, "UPDATE blobs SET ref_count = 0 WHERE did = ?", nil, urepo.Repo.Did).Error; err != nil {
			return err
		}
		for c, count := range refs {
			// An upload made before the import is permanent now, as one made
			// after it is: the imported records' declared types stand.
			if err := tx.Exec(ctx, "UPDATE blobs SET ref_count = ?, untethered = ? WHERE did = ? AND cid = ?", nil, count, false, urepo.Repo.Did, c.Bytes()).Error; err != nil {
				return err
			}
		}
		result := tx.Exec(ctx, "UPDATE repos SET root = ?, rev = ? WHERE did = ? AND rev = ?", nil, root.Bytes(), rev, urepo.Repo.Did, urepo.Rev)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return errImportConflict
		}
		return syncPublicBlobIndexRev(ctx, tx, urepo.Repo.Did)
	})
	if err != nil && !errors.Is(err, errImportConflict) {
		return fmt.Errorf("storing an imported repository: %w", err)
	}
	return err
}

// Validate against the CAR alone, not blocks left over from an earlier repo.
func readRepoImport(ctx context.Context, body []byte, did string) (*openedRepo, []carutil.Block, []models.Record, string, error) {
	im, err := repocore.ReadImport(ctx, body, did)
	if err != nil {
		return nil, nil, nil, "", err
	}
	clock := atmos.NewTIDClock(0)
	records := make([]models.Record, 0, len(im.Records))
	for _, rec := range im.Records {
		records = append(records, models.Record{
			Did: did, CreatedAt: clock.Next().String(), Nsid: rec.NSID, Rkey: rec.RKey,
			Cid: rec.CID.String(), Value: rec.Data,
		})
	}
	// Keep the tree and its records only: a new commit replaces the CAR's,
	// and no later write would ever remove a block the tree does not reach.
	live, err := repocore.Reachable(im.Store, im.Root)
	if err != nil {
		return nil, nil, nil, "", err
	}
	delete(live, im.Root)
	blocks := slices.DeleteFunc(im.Blocks, func(b carutil.Block) bool {
		keep := live[b.CID]
		delete(live, b.CID) // once: PostgreSQL refuses a batch that repeats a row
		return !keep
	})
	r := &openedRepo{did: did, tree: im.Tree, data: im.Commit.Data, clock: repocore.ClockFor(im.Commit.Rev)}
	return r, blocks, records, im.Commit.Rev, nil
}
