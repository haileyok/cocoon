package server

import (
	"context"
	"errors"
	"io"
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
	logger := s.logger.With("name", "handleImportRepo")

	urepo := e.Get("repo").(*models.RepoActor)
	if urepo.Repo.TakenDown() {
		return helpers.InputError(e, to.StringPtr("AccountTakedown"))
	}

	if _, err := xrpc.CheckEncoding(e.Request(), "application/vnd.ipld.car"); err != nil {
		return xrpc.Write(e, err)
	}
	body := http.MaxBytesReader(e.Response(), e.Request().Body, importRepoMaxBodyBytes)
	b, err := io.ReadAll(body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return e.JSON(http.StatusRequestEntityTooLarge, map[string]string{
				"error":   "RequestEntityTooLarge",
				"message": "imported repo CAR exceeds the 100 MB limit",
			})
		}
		logger.Error("could not read bytes in import request", "error", err)
		return helpers.ServerError(e, nil)
	}

	r, importedBlocks, records, sourceRev, err := readRepoImport(ctx, b, urepo.Repo.Did)
	if errors.Is(err, repocore.ErrRootCount) {
		return xrpc.Write(e, xrpc.ErrInvalidRequest(err.Error()))
	} else if err != nil {
		logger.Error("invalid repository import", "error", err)
		return helpers.InputError(e, nil)
	}
	// Match Indigo's relay drift tolerance. Adopting an arbitrarily future
	// clock can make the repository uneditable once its timestamp is exhausted.
	if atmos.TID(sourceRev).Time().After(time.Now().Add(5 * time.Minute)) {
		return helpers.InputError(e, nil)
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
			return helpers.InputError(e, nil)
		}
		for _, c := range cids {
			refs[c]++
			blobRefs = append(blobRefs, models.PublicBlobRef{Did: record.Did, Nsid: record.Nsid, Rkey: record.Rkey, BlobCid: c.String()})
		}
	}

	unlock := s.lockRepoWrite(urepo.Repo.Did)
	defer unlock()
	// Preserve Cocoon's policy of re-signing with the destination key. The
	// blocks are stored with the rev of this commit, so sign it first.
	signed := recording_blockstore.New(mst.NewMemBlockStore())
	root, rev, err := commitRepo(signed, r, urepo.Repo.SigningKey)
	if err != nil {
		logger.Error("could not sign the imported repository", "error", err)
		return helpers.ServerError(e, nil)
	}
	if rev <= floor {
		logger.Error("import revision cannot advance", "floor", floor)
		return helpers.ServerError(e, nil)
	}
	conflict := errors.New("repository changed during import")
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
			return conflict
		}
		return syncPublicBlobIndexRev(ctx, tx, urepo.Repo.Did)
	})
	if errors.Is(err, conflict) {
		return e.JSON(http.StatusConflict, map[string]string{"error": "InvalidSwap", "message": conflict.Error()})
	}
	if err != nil {
		logger.Error("could not commit repository import", "error", err)
		return helpers.ServerError(e, nil)
	}
	return e.NoContent(http.StatusOK)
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
