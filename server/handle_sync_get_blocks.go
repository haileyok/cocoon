package server

import (
	"errors"
	"fmt"
	"strings"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/jcalabro/atmos/mst"
	"github.com/labstack/echo/v4"
)

// getBlocksMaxCids bounds one getBlocks request. The reference PDS has no
// explicit cap, but Node's 16 KiB header limit holds a query to roughly 270
// CIDs; Go's 1 MiB default would allow ~17,000.
const getBlocksMaxCids = 1000

func (s *Server) handleGetBlocks(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleSyncGetBlocks")

	params, err := xrpc.GetParams(e, "com.atproto.sync.getBlocks")
	if err != nil {
		return xrpc.Write(e, err)
	}

	// Duplicates are dropped, as the reference PDS's block map does, so a
	// request can't ask for one large block over and over.
	wanted := params.Strings("cids")
	seen := make(map[cidutil.Key]struct{}, len(wanted))
	var cids []cidutil.Key
	for _, cs := range wanted {
		c, err := cidutil.DecodeKey(cs)
		if err != nil {
			return xrpc.InvalidRequest(e, "Invalid CID: "+cs)
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		cids = append(cids, c)
	}
	if len(cids) > getBlocksMaxCids {
		return xrpc.InvalidRequest(e, fmt.Sprintf("at most %d cids per request", getBlocksMaxCids))
	}

	repo, err := s.repoForRead(e, params.String("did"))
	if err != nil {
		return xrpc.Write(e, err)
	}
	rc, err := repo.head()
	if err != nil {
		return xrpc.InternalError(e, err)
	}

	// Fetch every block before answering, so a missing one is a 400 rather
	// than a truncated CAR. Memory is bounded by the dedupe and the cap above.
	bs := s.getBlockstore(ctx, repo.Did)
	found := make([][]byte, 0, len(cids))
	foundCids := make([]cidutil.Key, 0, len(cids))
	var missing []string
	for _, c := range cids {
		// Look rows up by their exact CID bytes, as before.
		b, err := bs.GetRaw(c.Bytes())
		if errors.Is(err, mst.ErrBlockNotFound) {
			missing = append(missing, c.String())
			continue
		}
		if err != nil {
			logger.Error("error reading block", "cid", c.String(), "error", err)
			return helpers.ServerError(e, nil)
		}
		found = append(found, b)
		foundCids = append(foundCids, c)
	}
	if len(missing) > 0 {
		return xrpc.InvalidRequest(e, "Could not find cids: "+strings.Join(missing, ","))
	}

	hb, err := carutil.Header(rc)
	if err != nil {
		logger.Error("error encoding car header", "error", err)
		return helpers.ServerError(e, nil)
	}

	// Write the CAR straight to the response.
	res := e.Response()
	res.Header().Set(echo.HeaderContentType, carType)
	res.WriteHeader(200)
	if _, err := res.Write(hb); err != nil {
		return nil // client went away
	}
	for i, b := range found {
		if err := carutil.WriteBlock(res, foundCids[i].Bytes(), b); err != nil {
			return nil
		}
	}
	return nil
}
