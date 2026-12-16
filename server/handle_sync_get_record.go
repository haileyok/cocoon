package server

import (
	"bytes"
	"errors"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// handleSyncGetRecord serves a CAR proving one record's presence or absence
// under the repo's head commit. As in the reference PDS (sync/getRecord.ts,
// repo's getRecords), a record that isn't there is not an error: the CAR
// holds the commit and the MST nodes a lookup visits, which together prove
// the key absent. An unknown DID is RepoNotFound.
func (s *Server) handleSyncGetRecord(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleSyncGetRecord")

	did := e.QueryParam("did")
	collection := e.QueryParam("collection")
	rkey := e.QueryParam("rkey")
	if _, err := atmos.ParseDID(did); err != nil {
		return helpers.InputError(e, nil)
	}
	if _, err := atmos.ParseNSID(collection); err != nil {
		return helpers.InputError(e, nil)
	}
	if _, err := atmos.ParseRecordKey(rkey); err != nil {
		return helpers.InputError(e, nil)
	}

	urepo, err := s.getRepoActorByDid(ctx, did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return helpers.InputError(e, to.StringPtr("RepoNotFound"))
	}
	if err != nil {
		logger.Error("error getting repo", "error", err)
		return helpers.ServerError(e, nil)
	}

	root, err := repoRootCID(urepo.Root)
	if err != nil {
		// No commit yet: the reference answers InvalidRequest "Could not
		// find repo" for an account without a repo root.
		return helpers.InputError(e, nil)
	}

	blocks, _, err := repocore.RecordProof(s.getBlockstore(ctx, urepo.Repo.Did), root, collection+"/"+rkey)
	if err != nil {
		logger.Error("error building record proof", "error", err)
		return helpers.ServerError(e, nil)
	}

	buf := new(bytes.Buffer)

	hb, err := carutil.Header(root)
	if err != nil {
		logger.Error("error encoding car header", "error", err)
		return helpers.ServerError(e, nil)
	}

	if _, err := buf.Write(hb); err != nil {
		logger.Error("error writing to car", "error", err)
		return helpers.ServerError(e, nil)
	}

	for _, blk := range blocks {
		if err := carutil.WriteBlock(buf, blk.CID.Bytes(), blk.Data); err != nil {
			logger.Error("error writing to car", "error", err)
			return helpers.ServerError(e, nil)
		}
	}

	return e.Stream(200, "application/vnd.ipld.car", bytes.NewReader(buf.Bytes()))
}
