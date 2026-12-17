package server

import (
	"bytes"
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

	did := e.Get("repo").(*models.RepoActor).Repo.Did

	// Check the DID document before taking the write lock: it is a network
	// fetch, and the lock holds up the account's writes.
	checked, err := s.getRepoActorByDid(ctx, did)
	if err != nil {
		logger.Error("error loading account for activation", "error", err)
		return helpers.ServerError(e, nil)
	}
	if checked.Repo.TakenDown() {
		return helpers.InputError(e, to.StringPtr("AccountTakedown"))
	}
	if !s.validAccountDID(ctx, checked) {
		return helpers.InputError(e, to.StringPtr("DID configuration could not be verified for this server"))
	}

	unlock := s.lockRepoWrite(did)
	defer unlock()
	urepo, err := s.getRepoActorByDid(ctx, did)
	if err != nil {
		logger.Error("error loading account for activation", "error", err)
		return helpers.ServerError(e, nil)
	}
	// A takedown may have landed since the session was checked; the
	// reference refuses to activate a taken-down account.
	if urepo.Repo.TakenDown() {
		return helpers.InputError(e, to.StringPtr("AccountTakedown"))
	}
	// The check above used what the DID document must match. Should any of
	// it have changed meanwhile, check again.
	if !sameDIDConfig(checked, urepo) && !s.validAccountDID(ctx, urepo) {
		return helpers.InputError(e, to.StringPtr("DID configuration could not be verified for this server"))
	}

	if err := s.db.Exec(ctx, "UPDATE repos SET deactivated = ? WHERE did = ?", nil, false, urepo.Repo.Did).Error; err != nil {
		logger.Error("error updating account status to deactivated", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := s.unparkSpacesMigration(ctx, urepo.Repo.Did); err != nil {
		logger.Error("error unparking spaces migration", "error", err)
	}

	// Announce the stored status rather than assuming active. Should reading
	// it back fail, announce active anyway: under the lock the account was
	// not taken down and is no longer deactivated, and relays must not get
	// the #identity and #sync below without an #account event.
	if err := s.emitAccountStatus(ctx, urepo.Repo.Did); err != nil {
		logger.Error("error announcing account status, announcing active", "error", err)
		s.evtman.AddEvent(context.TODO(), &firehose.Event{
			RepoAccount: &comatproto.SyncSubscribeRepos_Account{
				Active: true,
				DID:    urepo.Repo.Did,
				Seq:    time.Now().UnixMicro(),
				Time:   httpclient.FormatISO8601(time.Now()),
			},
		})
	}

	s.announceHandleAndHead(ctx, urepo)

	return e.NoContent(200)
}

// announceHandleAndHead sends the #identity and #sync that follow #account
// when an account becomes active again. Writes made while it was inactive sent
// no events, so relays need its current head (Sync v1.1 #sync) to verify the
// next #commit against.
func (s *Server) announceHandleAndHead(ctx context.Context, urepo *models.RepoActor) {
	s.evtman.AddEvent(ctx, &firehose.Event{
		RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{
			DID:    urepo.Repo.Did,
			Handle: gt.Some(urepo.Handle),
			Time:   httpclient.FormatISO8601(time.Now()),
		},
	})

	if len(urepo.Repo.Root) > 0 {
		root, err := cbor.ParseCIDBytes(urepo.Repo.Root)
		if err != nil {
			s.logger.Error("error casting repo root for sync event", "error", err)
		} else if err := s.emitRepoSync(context.TODO(), urepo.Repo.Did, urepo.Repo.Rev, root); err != nil {
			s.logger.Error("error emitting repo sync event", "error", err)
		}
	}
}

// sameDIDConfig reports whether two loads of an account agree on everything
// validAccountDID compares with the DID document.
func sameDIDConfig(a, b *models.RepoActor) bool {
	return a.Repo.Did == b.Repo.Did && a.Handle == b.Handle &&
		bytes.Equal(a.Repo.SigningKey, b.Repo.SigningKey) &&
		bytes.Equal(a.Repo.KemKey, b.Repo.KemKey)
}
