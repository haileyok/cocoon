package server

import (
	"bytes"
	"io"
	"net/http"
	"strings"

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

func payloadTooLarge(e echo.Context) error {
	return xrpc.Fail(e, http.StatusRequestEntityTooLarge, "PayloadTooLargeError", "request entity too large")
}

// requestBodyLimit applies limitBody to the routes that don't go through
// addRoutes' method, which applies it after authentication. It runs after
// routing, so e.Path() is the matched route pattern.
func requestBodyLimit(next echo.HandlerFunc) echo.HandlerFunc {
	limited := limitBody(next)
	return func(e echo.Context) error {
		nsid, isMethod := strings.CutPrefix(e.Path(), "/xrpc/")
		// The Spaces methods have their own registration (space_routes.go).
		if isMethod && !strings.HasPrefix(nsid, "com.atproto.space.") && !strings.HasPrefix(nsid, "com.atproto.memberspace.") {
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
