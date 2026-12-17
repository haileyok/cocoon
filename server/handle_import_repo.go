package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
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
	did := urepo.Repo.Did
	im, err := repocore.ReadImport(ctx, b, did)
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
	floor := im.Commit.Rev
	if atmos.TID(floor).Time().After(time.Now().Add(5 * time.Minute)) {
		return errInvalidImport
	}
	// Replacing an existing repository must not move its revision backwards,
	// including when either side has commits ahead of the local wall clock.
	// Malformed legacy revisions are not ordering boundaries.
	if isValidRev(urepo.Rev) {
		floor = max(floor, urepo.Rev)
	}

	// This holds up all other imports. Another holder may take long, such as an
	// upload to S3, which has no time limit, so wait no longer than the client.
	unlock, err := s.repoWriteLocks.lock(ctx, did)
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
	key, err := atcrypto.ParsePrivateK256(urepo.Repo.SigningKey)
	if err != nil {
		return fmt.Errorf("parsing the signing key of %s: %w", did, err)
	}
	rev := repocore.ClockFor(floor).Next().String()
	if rev <= floor {
		return fmt.Errorf("the revision of an import cannot advance beyond %s", floor)
	}
	root, commit, err := repocore.SignCommit(did, rev, im.Commit.Data, key)
	if err != nil {
		return fmt.Errorf("signing an imported repository: %w", err)
	}

	err = s.db.Transaction(ctx, func(tx *db.DB) error {
		// Import replaces public references and their completeness marker in
		// the same transaction as records/root/counts, under the repository lock.
		for _, table := range []string{"records", "blocks", "public_blob_refs"} {
			if err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE did = ?", nil, did).Error; err != nil {
				return err
			}
		}
		// On SQLite every other write waits for this transaction, so write
		// rows in batches.
		put := func(blocks []carutil.Block) error {
			return sqlite_blockstore.New(ctx, did, tx).AtRev(rev).PutMany(blocks)
		}
		if err := put([]carutil.Block{{CID: root, Data: commit}}); err != nil {
			return err
		}
		batch := make([]carutil.Block, 0, importBatch)
		for block := range im.Blocks() {
			if batch = append(batch, block); len(batch) == importBatch {
				if err := put(batch); err != nil {
					return err
				}
				batch = batch[:0]
			}
		}
		if err := put(batch); err != nil {
			return err
		}
		if err := importRecords(ctx, tx, im, did, rev); err != nil {
			return err
		}
		if err := tx.Save(ctx, &models.PublicBlobIndex{Did: did, Complete: true}, nil).Error; err != nil {
			return err
		}
		result := tx.Exec(ctx, "UPDATE repos SET root = ?, rev = ? WHERE did = ? AND rev = ?", nil, root.Bytes(), rev, did, urepo.Rev)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return errImportConflict
		}
		return syncPublicBlobIndexRev(ctx, tx, did)
	})
	if err != nil && !errors.Is(err, errImportConflict) {
		return fmt.Errorf("storing an imported repository: %w", err)
	}
	return err
}

// importBatch is how many rows an import makes at a time. One statement has at
// most 200.
const importBatch = 200

// importRecords stores the records, the blobs they refer to and how often each
// uploaded blob is referred to.
func importRecords(ctx context.Context, tx *db.DB, im *repocore.Import, did, rev string) error {
	gdb := tx.Client().WithContext(ctx)
	var uploaded [][]byte
	if err := gdb.Raw("SELECT DISTINCT cid FROM blobs WHERE did = ? AND cid IS NOT NULL", did).Scan(&uploaded).Error; err != nil {
		return err
	}
	counts := make(map[string]int, len(uploaded))
	for _, c := range uploaded {
		counts[string(c)] = 0
	}

	clock := atmos.NewTIDClock(0)
	records := make([]models.Record, 0, importBatch)
	refs := make([]models.PublicBlobRef, 0, importBatch)
	flush := func() error {
		if len(records) > 0 {
			if err := gdb.CreateInBatches(&records, 100).Error; err != nil {
				return err
			}
		}
		if len(refs) > 0 {
			if err := gdb.CreateInBatches(&refs, 100).Error; err != nil {
				return err
			}
		}
		records, refs = records[:0], refs[:0]
		return nil
	}
	if err := im.Records(func(rec repocore.ImportRecord) error {
		record := models.Record{
			Did: did, CreatedAt: clock.Next().String(), Nsid: rec.NSID, Rkey: rec.RKey,
			Cid: rec.CID.String(), Value: rec.Data,
		}
		cids, err := storedBlobCids(record)
		if err != nil {
			return err
		}
		for _, c := range cids {
			if n, ok := counts[string(c.Bytes())]; ok {
				counts[string(c.Bytes())] = n + 1
			}
			refs = append(refs, models.PublicBlobRef{Did: did, Nsid: rec.NSID, Rkey: rec.RKey, BlobCid: c.String(), Rev: rev})
		}
		if records = append(records, record); len(records) < importBatch && len(refs) < importBatch {
			return nil
		}
		return flush()
	}); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}

	if err := tx.Exec(ctx, "UPDATE blobs SET ref_count = 0 WHERE did = ?", nil, did).Error; err != nil {
		return err
	}
	for c, count := range counts {
		if count == 0 {
			continue
		}
		// An upload made before the import is permanent now, as one made
		// after it is: the imported records' declared types stand.
		if err := tx.Exec(ctx, "UPDATE blobs SET ref_count = ?, untethered = ? WHERE did = ? AND cid = ?", nil, count, false, did, []byte(c)).Error; err != nil {
			return err
		}
	}
	return nil
}
