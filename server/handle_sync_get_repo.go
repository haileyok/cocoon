package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/jcalabro/atmos/cbor"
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
	var head cbor.CID
	var car *readAhead // nil if the client needs none of the blocks
	stop := func() {
		if car != nil {
			car.stop()
			car = nil
		}
	}
	defer stop()
	// The account and the blocks are read in two statements. A write in between
	// does no harm, as writeRepoCAR reads the head again. An import would: the
	// floor is from before it then.
	_, err := readRepo(ctx, s, did, func() (none struct{}, err error) {
		stop()
		repo, err := s.repoForRead(e, did)
		if err != nil {
			return none, err
		}
		if head, err = repo.head(); err != nil {
			return none, err
		}
		if e.Request().Method == http.MethodHead || since != "" && isValidRev(repo.Rev) && repo.Rev <= since {
			return none, nil
		}
		from := since
		if from < repo.SinceFloor {
			from = "" // what is newer than that isn't known: send it all
		}
		car = s.readAheads.start(ctx, func(ctx context.Context, w io.Writer) error { return s.writeRepoCAR(ctx, w, repo.Did, from) })
		return none, car.wait()
	})
	if errors.Is(err, errNoRepoRoot) {
		return xrpc.InvalidRequest(e, "Could not find repo for DID: "+did)
	}
	if errors.Is(err, errNoRepoBlocks) {
		// Either the account was deleted just now, or its blocks are missing.
		if _, gone := s.repoForRead(e, did); gone != nil {
			err = gone
		}
	}
	if errors.Is(err, errCutOff) {
		e.Response().Header().Set("Retry-After", "60")
	}
	if err != nil {
		return xrpc.Write(e, err)
	}
	if e.Request().Method == http.MethodHead {
		// The size isn't known without reading it all.
		return e.Blob(http.StatusOK, carType, nil)
	}
	if car == nil {
		// The client has everything: a CAR that names the head and is empty.
		header, err := carutil.Header(head)
		if err != nil {
			return xrpc.InternalError(e, fmt.Errorf("encoding CAR header: %w", err))
		}
		return e.Blob(http.StatusOK, carType, header)
	}
	return s.sendReadAhead(e, carType, car)
}
