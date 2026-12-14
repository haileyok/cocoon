package server

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/bluesky-social/indigo/carstore"
	"github.com/haileyok/cocoon/internal/helpers"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	cbor "github.com/ipfs/go-ipld-cbor"
	ipld "github.com/ipfs/go-ipld-format"
	"github.com/ipld/go-car"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// getBlocksMaxCids bounds one getBlocks request. The reference PDS has no
// explicit cap, but Node's 16 KiB header limit holds a query to roughly 270
// CIDs; Go's 1 MiB default would allow ~17,000.
const getBlocksMaxCids = 1000

type ComAtprotoSyncGetBlocksRequest struct {
	Did  string   `query:"did"`
	Cids []string `query:"cids"`
}

func (s *Server) handleGetBlocks(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleSyncGetBlocks")

	// Query only: the repo read gate vets the did query parameter, so a JSON
	// body must not be able to name a different repo.
	var req ComAtprotoSyncGetBlocksRequest
	if err := bindQuery(e, &req); err != nil {
		return helpers.InputError(e, nil)
	}

	// Duplicates are dropped, as the reference PDS's block map does, so a
	// request can't ask for one large block over and over.
	seen := make(map[cid.Cid]struct{}, len(req.Cids))
	var cids []cid.Cid
	for _, cs := range req.Cids {
		c, err := cid.Decode(cs)
		if err != nil {
			return helpers.InputError(e, to.StringPtr("InvalidRequest"))
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		cids = append(cids, c)
	}
	if len(cids) > getBlocksMaxCids {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": fmt.Sprintf("at most %d cids per request", getBlocksMaxCids)})
	}

	urepo, err := s.getRepoActorByDid(ctx, req.Did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return helpers.InputError(e, to.StringPtr("RepoNotFound"))
	}
	if err != nil {
		logger.Error("error looking up repo", "error", err)
		return helpers.ServerError(e, nil)
	}

	rc, err := cid.Cast(urepo.Root)
	if err != nil {
		logger.Error("error parsing repo root", "error", err)
		return helpers.ServerError(e, nil)
	}

	// Fetch every block before answering, so a missing one is a 400 rather
	// than a truncated CAR. Memory is bounded by the dedupe and the cap above.
	bs := s.getBlockstore(urepo.Repo.Did)
	found := make([]blocks.Block, 0, len(cids))
	var missing []string
	for _, c := range cids {
		b, err := bs.Get(ctx, c)
		if ipld.IsNotFound(err) {
			missing = append(missing, c.String())
			continue
		}
		if err != nil {
			logger.Error("error reading block", "cid", c, "error", err)
			return helpers.ServerError(e, nil)
		}
		found = append(found, b)
	}
	if len(missing) > 0 {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Could not find cids: " + strings.Join(missing, ",")})
	}

	hb, err := cbor.DumpObject(&car.CarHeader{
		Roots:   []cid.Cid{rc},
		Version: 1,
	})
	if err != nil {
		logger.Error("error encoding car header", "error", err)
		return helpers.ServerError(e, nil)
	}

	// Write the CAR straight to the response.
	res := e.Response()
	res.Header().Set(echo.HeaderContentType, "application/vnd.ipld.car")
	res.WriteHeader(200)
	if _, err := carstore.LdWrite(res, hb); err != nil {
		return nil // client went away
	}
	for _, b := range found {
		if _, err := carstore.LdWrite(res, b.Cid().Bytes(), b.RawData()); err != nil {
			return nil
		}
	}
	return nil
}
