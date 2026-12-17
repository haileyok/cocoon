package server

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleGetRecommendedDidCredentials(e echo.Context) error {
	repo := e.Get("repo").(*models.RepoActor)
	k, err := atcrypto.ParsePrivateK256(repo.SigningKey)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("reading the account's signing key: %w", err))
	}
	// Includes the #atproto_kem key when the account has one, so a migration
	// or a self-managed DID document publishes it.
	kemDidKey, err := accountKemDIDKey(repo.Repo)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("reading the account's KEM key: %w", err))
	}
	creds, err := s.plcClient.CreateDidCredentials(k, kemDidKey, "", repo.Actor.Handle)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("making the credentials: %w", err))
	}
	if !strings.HasPrefix(repo.Repo.Did, "did:plc:") {
		creds.RotationKeys = nil // only PLC has them
	}
	if repo.Actor.Handle == "" {
		creds.AlsoKnownAs = nil
	}
	return e.JSON(http.StatusOK, creds)
}
