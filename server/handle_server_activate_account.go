package server

import (
	"context"
	"time"

	"github.com/jcalabro/atmos/cbor"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/models"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/gt"
	"github.com/labstack/echo/v4"
)

type ComAtprotoServerActivateAccountRequest struct {
	// NOTE: this implementation will not pay attention to this value
	DeleteAfter time.Time `json:"deleteAfter"`
}

func (s *Server) handleServerActivateAccount(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleServerActivateAccount")

	var req ComAtprotoServerDeactivateAccountRequest
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding", "error", err)
		return helpers.ServerError(e, nil)
	}

	urepo := e.Get("repo").(*models.RepoActor)
	unlock := s.lockRepoWrite(urepo.Repo.Did)
	defer unlock()
	urepo, err := s.getRepoActorByDid(ctx, urepo.Repo.Did)
	if err != nil {
		logger.Error("error loading account for activation", "error", err)
		return helpers.ServerError(e, nil)
	}

	if !s.validAccountDID(ctx, urepo) {
		return helpers.InputError(e, to.StringPtr("DID configuration could not be verified for this server"))
	}

	if err := s.db.Exec(ctx, "UPDATE repos SET deactivated = ? WHERE did = ?", nil, false, urepo.Repo.Did).Error; err != nil {
		logger.Error("error updating account status to deactivated", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := s.unparkSpacesMigration(ctx, urepo.Repo.Did); err != nil {
		logger.Error("error unparking spaces migration", "error", err)
	}

	s.evtman.AddEvent(context.TODO(), &firehose.Event{
		RepoAccount: &comatproto.SyncSubscribeRepos_Account{
			Active: true,
			DID:    urepo.Repo.Did,
			Seq:    time.Now().UnixMicro(), // TODO: bad puppy
			Time:   time.Now().Format(httpclient.ISO8601),
		},
	})

	s.evtman.AddEvent(ctx, &firehose.Event{
		RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{
			DID:    urepo.Repo.Did,
			Handle: gt.Some(urepo.Handle),
			Time:   time.Now().Format(httpclient.ISO8601),
		},
	})

	// Announce the repo's current head so relays learn the active account's
	// authoritative state (Sync v1.1 #sync event).
	if len(urepo.Repo.Root) > 0 {
		root, err := cbor.ParseCIDBytes(urepo.Repo.Root)
		if err != nil {
			logger.Error("error casting repo root for sync event", "error", err)
		} else if err := s.emitRepoSync(context.TODO(), urepo.Repo.Did, urepo.Repo.Rev, root); err != nil {
			logger.Error("error emitting repo sync event", "error", err)
		}
	}

	return e.NoContent(200)
}
