package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleSyncGetRepo(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.sync.getRepo")
	if err != nil {
		return xrpc.Write(e, err)
	}
	return s.sendRepo(e, params.String("did"), params.String("since"))
}

// sendRepo answers with did's repo as a CAR, or with only the blocks written
// after the rev since, if that is set.
func (s *Server) sendRepo(e echo.Context, did, since string) error {
	ctx := e.Request().Context()
	repo, err := s.repoForRead(e, did)
	if err != nil {
		return xrpc.Write(e, err)
	}
	head, err := repo.head()
	if errors.Is(err, errNoRepoRoot) {
		return xrpc.InvalidRequest(e, "Could not find repo for DID: "+did)
	}
	if err != nil {
		return xrpc.InternalError(e, err)
	}
	if e.Request().Method == http.MethodHead {
		// The size isn't known without reading it all.
		return e.Blob(http.StatusOK, carType, nil)
	}
	if since != "" && isValidRev(repo.Rev) && repo.Rev <= since {
		// The caller has everything: a CAR that names the head and is empty.
		header, err := carutil.Header(head)
		if err != nil {
			return xrpc.InternalError(e, fmt.Errorf("encoding CAR header: %w", err))
		}
		return e.Blob(http.StatusOK, carType, header)
	}
	if since != "" {
		// Blocks used to be stored with the time they were written instead of
		// their commit's rev. If revs run ahead of the clock, as after an
		// import, such a block looks older than a rev that lacks it. So send
		// everything until the repo has a commit stored with its own rev.
		var stored string
		if err := s.db.Raw(ctx, "SELECT rev FROM blocks WHERE did = ? AND cid = ?", nil, repo.Did, repo.Root).Scan(&stored).Error; err != nil {
			return xrpc.InternalError(e, fmt.Errorf("reading the head's rev: %w", err))
		}
		if stored != repo.Rev {
			since = ""
		}
	}

	car := s.readRepoCAR(ctx, repo.Did, since)
	defer car.stop()
	chunk, err := car.next()
	if errors.Is(err, errNoRepoBlocks) {
		// Either the account was deleted just now, or its blocks are missing.
		if _, gone := s.repoForRead(e, did); gone != nil {
			err = gone
		}
	}
	if err != nil {
		return xrpc.Write(e, err)
	}
	res := e.Response()
	res.Header().Set(echo.HeaderContentType, carType)
	res.WriteHeader(http.StatusOK)
	for err == nil {
		if _, err := res.Write(chunk); err != nil {
			return nil // the client went away
		}
		car.free(chunk)
		chunk, err = car.next()
	}
	if err != io.EOF {
		// A CAR doesn't say how long it is, so one that just ended here would
		// look whole. Break the connection instead.
		if ctx.Err() == nil {
			s.logger.Error("reading a repo failed after part of it was sent", "did", repo.Did, "error", err)
		}
		panic(http.ErrAbortHandler)
	}
	return nil
}
