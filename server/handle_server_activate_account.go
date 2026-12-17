package server

import (
	"bytes"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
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

	if err := s.storeDeactivated(ctx, did, false); err != nil {
		logger.Error("error activating account", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := s.unparkSpacesMigration(ctx, did); err != nil {
		logger.Error("error unparking spaces migration", "error", err)
	}

	return e.NoContent(200)
}

// sameDIDConfig reports whether two loads of an account agree on everything
// validAccountDID compares with the DID document.
func sameDIDConfig(a, b *models.RepoActor) bool {
	return a.Repo.Did == b.Repo.Did && a.Handle == b.Handle &&
		bytes.Equal(a.Repo.SigningKey, b.Repo.SigningKey) &&
		bytes.Equal(a.Repo.KemKey, b.Repo.KemKey)
}
