package server

import (
	"bytes"
	"io"
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

// Request body limits, copied from the reference PDS: its xrpc server parses
// JSON bodies up to 150 KiB unless a method raises its jsonLimit.
const defaultBodyLimit = 150 * 1024

// bodyLimitForRoute returns the body limit for a matched route, or -1 for
// routes that enforce their own (larger) cap or stream the body onward.
func bodyLimitForRoute(path string) int64 {
	switch path {
	case "/xrpc/com.atproto.repo.uploadBlob", // the configured blob upload limit
		"/xrpc/com.atproto.repo.importRepo",       // importRepoMaxBodyBytes
		"/xrpc/com.atproto.space.importRepo",      // readImportBody
		"/xrpc/com.atproto.space.importSpaceMeta", // readImportBody
		"/oauth/par", "/oauth/token", "/oauth/revoke", // readOauthParams
		"/xrpc/*": // the service proxy streams the body upstream, as pipethrough does
		return -1
	// Methods whose handlers raise jsonLimit in the reference PDS.
	case "/xrpc/com.atproto.repo.createRecord",
		"/xrpc/com.atproto.repo.putRecord",
		"/xrpc/com.atproto.repo.applyWrites",
		"/xrpc/com.atproto.space.createRecord",
		"/xrpc/com.atproto.space.putRecord",
		"/xrpc/com.atproto.space.applyWrites":
		return 1_000_000
	case "/xrpc/app.bsky.actor.putPreferences":
		return 300 * 1024
	}
	return defaultBodyLimit
}

// closeAfterAnswer is for an answer to a request whose body isn't read.
func closeAfterAnswer(e echo.Context) {
	if e.Request().ProtoMajor == 1 {
		// Otherwise net/http waits for the rest of the body before it answers.
		e.Response().Header().Set("Connection", "close")
	}
}

func payloadTooLarge(e echo.Context) error {
	closeAfterAnswer(e)
	return xrpc.Fail(e, http.StatusRequestEntityTooLarge, "PayloadTooLargeError", "request entity too large")
}

// requestBodyLimit applies limitBody to every route but those that do so
// themselves, so that a route has a limit unless someone decides otherwise. It
// runs after routing, so e.Path() is the matched route pattern.
func (s *Server) requestBodyLimit(next echo.HandlerFunc) echo.HandlerFunc {
	limited := limitBody(next)
	return func(e echo.Context) error {
		if s.limitedAfterAuth[e.Path()] {
			return next(e)
		}
		return limited(e)
	}
}

// limitBody caps a request's body by its route, so that no request can make a
// handler buffer an arbitrarily large one.
func limitBody(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		limit := bodyLimitForRoute(e.Path())
		req := e.Request()
		if limit < 0 || req.Body == nil || req.Body == http.NoBody {
			return next(e)
		}
		if req.ContentLength > limit {
			return payloadTooLarge(e)
		}
		if req.ContentLength < 0 {
			// A chunked body has no declared length. Read it here, up to the
			// limit, so an oversized one gets a 413 rather than whatever error
			// the handler makes of a truncated body.
			buf, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
			if err != nil {
				return xrpc.Write(e, xrpc.NewError(http.StatusBadRequest, "BadRequestError", "request aborted").Wrap(err))
			}
			if int64(len(buf)) > limit {
				return payloadTooLarge(e)
			}
			req.Body = io.NopCloser(bytes.NewReader(buf))
			return next(e)
		}
		req.Body = http.MaxBytesReader(e.Response(), req.Body, limit)
		return next(e)
	}
}
