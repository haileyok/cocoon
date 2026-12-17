package server

import (
	"errors"
	"strings"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type ComAtprotoRepoDescribeRepoResponse struct {
	Did             string          `json:"did"`
	Handle          string          `json:"handle"`
	DidDoc          identity.DidDoc `json:"didDoc"`
	Collections     []string        `json:"collections"`
	HandleIsCorrect bool            `json:"handleIsCorrect"`
}

func (s *Server) handleDescribeRepo(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleDescribeRepo")

	// repo is a handle or a DID, as in the reference's assertRepoAvailability.
	did, err := s.repoParamDid(e, e.QueryParam("repo"))
	var repo *models.RepoActor
	if err == nil {
		repo, err = s.getRepoActorByDid(ctx, did)
	}
	if errors.Is(err, errInvalidRepoIdent) {
		return helpers.InputError(e, nil)
	}
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			return helpers.InputError(e, to.StringPtr("RepoNotFound"))
		}

		logger.Error("error looking up repo", "error", err)
		return helpers.ServerError(e, nil)
	}

	handleIsCorrect := true

	diddoc, err := s.passport.FetchDoc(e.Request().Context(), repo.Repo.Did)
	if err != nil {
		// The reference answers a failed resolution with 400 InvalidRequest
		// "Could not resolve DID: ..." (describeRepo.ts), a document for
		// another DID included.
		var mismatch *identity.DidDocIdMismatchError
		if errors.As(err, &mismatch) {
			logger.Warn("did document is for another did", "did", repo.Repo.Did, "error", err)
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Could not resolve DID: " + err.Error()})
		}
		logger.Error("error fetching diddoc", "error", err)
		return helpers.ServerError(e, nil)
	}

	dochandle := didDocHandle(diddoc)

	if !strings.EqualFold(repo.Handle, dochandle) {
		handleIsCorrect = false
	}

	if handleIsCorrect {
		resolvedDid, err := s.passport.ResolveHandle(e.Request().Context(), repo.Handle)
		if err != nil {
			if errors.Is(err, identity.ErrHandleNotFound) {
				logger.Debug("handle does not resolve", "did", repo.Repo.Did, "handle", repo.Handle, "error", err)
			} else {
				logger.Error("error resolving handle", "did", repo.Repo.Did, "handle", repo.Handle, "error", err)
			}
			handleIsCorrect = false
		} else if resolvedDid != repo.Repo.Did {
			handleIsCorrect = false
		}
	}

	var records []models.Record
	if err := s.db.Raw(ctx, "SELECT DISTINCT(nsid) FROM records WHERE did = ?", nil, repo.Repo.Did).Scan(&records).Error; err != nil {
		logger.Error("error getting collections", "error", err)
		return helpers.ServerError(e, nil)
	}

	var collections []string = make([]string, 0, len(records))
	for _, r := range records {
		collections = append(collections, r.Nsid)
	}

	return e.JSON(200, ComAtprotoRepoDescribeRepoResponse{
		Did:             repo.Repo.Did,
		Handle:          repo.Handle,
		DidDoc:          *diddoc,
		Collections:     collections,
		HandleIsCorrect: handleIsCorrect,
	})
}
