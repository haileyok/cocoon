package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	atp "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/ipfscompat"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos"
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
	if err != nil {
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
	clock := syntax.ClockFromTID(syntax.TID(floor))
	r.Clock = &clock
	refs, err := countBlobRefs(records)
	if err != nil {
		return helpers.InputError(e, nil)
	}

	unlock := s.lockRepoWrite(urepo.Repo.Did)
	defer unlock()
	conflict := errors.New("repository changed during import")
	err = s.db.Transaction(ctx, func(tx *db.DB) error {
		bs := sqlite_blockstore.New(urepo.Repo.Did, tx)
		if err := tx.Exec(ctx, "DELETE FROM records WHERE did = ?", nil, urepo.Repo.Did).Error; err != nil {
			return err
		}
		if err := tx.Exec(ctx, "DELETE FROM blocks WHERE did = ?", nil, urepo.Repo.Did).Error; err != nil {
			return err
		}
		for _, block := range importedBlocks {
			if err := bs.Put(ctx, block); err != nil {
				return err
			}
		}
		// Preserve Cocoon's policy of re-signing with the destination key.
		root, rev, err := commitRepo(ctx, bs, r, urepo.Repo.SigningKey)
		if err != nil {
			return err
		}
		if rev <= floor {
			return fmt.Errorf("import revision cannot advance beyond %s", floor)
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
		for _, record := range records {
			if _, err := replacePublicBlobRefs(ctx, tx, record, rev); err != nil {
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
			if err := tx.Exec(ctx, "UPDATE blobs SET ref_count = ? WHERE did = ? AND cid = ?", nil, count, urepo.Repo.Did, c.Bytes()).Error; err != nil {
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
func readRepoImport(ctx context.Context, body []byte, did string) (*atp.Repo, []blocks.Block, []models.Record, string, error) {
	// Frame-check every section up front, so a truncated or empty section is
	// an error and never mistaken for a clean end of the CAR.
	for remaining := body; len(remaining) > 0; {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, "", err
		}
		size, n := binary.Uvarint(remaining)
		if n <= 0 || size == 0 || size > uint64(len(remaining)-n) {
			return nil, nil, nil, "", fmt.Errorf("invalid CAR section length")
		}
		remaining = remaining[n+int(size):]
	}
	cs, err := carutil.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, nil, nil, "", err
	}
	if len(cs.Roots) != 1 {
		return nil, nil, nil, "", fmt.Errorf("expected one CAR root")
	}
	bs := atp.NewTinyBlockstore()
	var imported []blocks.Block
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, "", err
		}
		block, err := cs.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, nil, "", err
		}
		if err := bs.Put(ctx, block); err != nil {
			return nil, nil, nil, "", err
		}
		imported = append(imported, block)
	}
	rootCid := ipfscompat.ToIPFS(cs.Roots[0])
	root, err := bs.Get(ctx, rootCid)
	if err != nil {
		return nil, nil, nil, "", err
	}
	var commit atp.Commit
	if err := commit.UnmarshalCBOR(bytes.NewReader(root.RawData())); err != nil {
		return nil, nil, nil, "", err
	}
	if err := commit.VerifyStructure(); err != nil {
		return nil, nil, nil, "", err
	}
	if commit.DID != did {
		return nil, nil, nil, "", fmt.Errorf("commit DID does not match account")
	}
	r, err := openRepo(ctx, bs, rootCid, did)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if r.MST.IsPartial() {
		return nil, nil, nil, "", fmt.Errorf("incomplete repository tree")
	}
	if err := r.MST.Verify(); err != nil {
		return nil, nil, nil, "", err
	}
	var records []models.Record
	clock := atmos.NewTIDClock(0)
	var previous string
	err = r.MST.Walk(func(key []byte, c cid.Cid) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if string(key) <= previous {
			return fmt.Errorf("repository keys are not strictly ordered")
		}
		previous = string(key)
		nsid, rkey, ok := strings.Cut(string(key), "/")
		if !ok {
			return fmt.Errorf("invalid record path")
		}
		if _, err := atmos.ParseNSID(nsid); err != nil {
			return err
		}
		if _, err := atmos.ParseRecordKey(rkey); err != nil {
			return err
		}
		block, err := bs.Get(ctx, c)
		if err != nil {
			return err
		}
		if _, err := lexdata.DecodeStoredRecord(block.RawData()); err != nil {
			return err
		}
		records = append(records, models.Record{
			Did: did, CreatedAt: clock.Next().String(), Nsid: nsid, Rkey: rkey,
			Cid: c.String(), Value: block.RawData(),
		})
		return nil
	})
	if err != nil {
		return nil, nil, nil, "", err
	}
	return r, imported, records, commit.Rev, nil
}
