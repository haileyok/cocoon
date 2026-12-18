package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/recentblocks"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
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
	// What the account has now is what this replaces, also if that is the repo of
	// an import it waited for: the last one wins, as in the reference. A record
	// written from here on is not to be lost like that.
	if urepo, err = s.importTarget(ctx, urepo.Repo.Did); err != nil {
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
	if _, err := s.sameImportTarget(ctx, urepo); err != nil {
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

// importRepo replaces the repo of urepo by the one in a CAR, unless it has changed
// since urepo was read.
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
	unlock, err := s.waitForRepoWrite(ctx, did)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.unpackRecentBlocks(ctx, s.db, did); errors.Is(err, recentblocks.ErrDamaged) {
		// Nobody can read the old repo any more, and this replaces it.
		logger.Error("the last blocks of a repo are damaged; importing another one all the same", "did", did, "error", err)
	} else if err != nil {
		return fmt.Errorf("moving the recent blocks: %w", err)
	}
	// Anything may have changed while this waited.
	if urepo, err = s.sameImportTarget(ctx, urepo); err != nil {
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

	err = s.storeImport(ctx, did, urepo.Repo.Root, im, root, commit, rev)
	var known *xrpc.Error
	if err != nil && !errors.As(err, &known) {
		return fmt.Errorf("storing an imported repository: %w", err)
	}
	return err
}
