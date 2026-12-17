package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

var errAccountNotHere = xrpc.NewError(http.StatusBadRequest, "AccountNotFound", "user not found")

func (s *Server) handleServerActivateAccount(e echo.Context) error {
	if err := s.activateAccount(e.Request().Context(), e.Get("repo").(*models.RepoActor).Repo.Did); err != nil {
		return xrpc.Write(e, plcError(err))
	}
	return e.NoContent(http.StatusOK)
}

// activateAccount makes an account active once its DID document says it lives
// here.
func (s *Server) activateAccount(ctx context.Context, did string) error {
	// Check the DID document before taking the write lock: it is a network
	// fetch, and the lock holds up the account's writes.
	checked, err := s.accountToActivate(ctx, did)
	if err != nil {
		return err
	}
	if err := s.checkDIDDocument(ctx, checked); err != nil {
		return err
	}

	unlock := s.lockRepoWrite(did)
	defer unlock()
	acct, err := s.accountToActivate(ctx, did)
	if err != nil {
		return err
	}
	// The check above used what the DID document must match. Should any of
	// it have changed meanwhile, check again.
	if !sameDIDConfig(checked, acct) {
		if err := s.checkDIDDocument(ctx, acct); err != nil {
			return err
		}
	}
	return s.storeDeactivated(ctx, did, false)
}

// accountToActivate loads an account, unless it is taken down: the reference
// refuses to activate one.
func (s *Server) accountToActivate(ctx context.Context, did string) (*models.RepoActor, error) {
	acct, err := s.getRepoActorByDid(ctx, did)
	if errors.Is(err, gorm.ErrRecordNotFound) || err == nil && acct.Repo.TakenDown() {
		return nil, errAccountNotHere
	}
	return acct, err
}

// sameDIDConfig reports whether two loads of an account agree on everything
// checkDIDDocument compares with the DID document.
func sameDIDConfig(a, b *models.RepoActor) bool {
	return a.Repo.Did == b.Repo.Did && a.Handle == b.Handle &&
		bytes.Equal(a.Repo.SigningKey, b.Repo.SigningKey) &&
		bytes.Equal(a.Repo.KemKey, b.Repo.KemKey)
}
