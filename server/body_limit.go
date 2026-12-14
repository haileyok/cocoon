package server

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

// Request body limits, copied from the reference PDS: its xrpc server parses
// JSON bodies up to 150 KiB (and text up to 100 KiB) unless a method raises
// the limit.
const (
	defaultBodyLimit = 150 * 1024
	spaceWriteLimit  = 1_000_000
)

// bodyLimitForRoute returns the body limit for a matched route, or -1 for
// routes that enforce their own (larger) cap or stream the body onward.
func bodyLimitForRoute(path string) int64 {
	switch path {
	case "/xrpc/com.atproto.repo.uploadBlob", // the configured blob upload limit
		"/xrpc/com.atproto.repo.importRepo",       // importRepoMaxBodyBytes
		"/xrpc/com.atproto.space.importRepo",      // readImportBody
		"/xrpc/com.atproto.space.importSpaceMeta", // readImportBody
		"/xrpc/*": // the service proxy streams the body upstream, as pipethrough does
		return -1
	case "/xrpc/com.atproto.space.createRecord", "/xrpc/com.atproto.space.applyWrites":
		return spaceWriteLimit
	}
	return defaultBodyLimit
}

// requestBodyLimit caps every request body by its route, so an anonymous
// request can't make a handler buffer an arbitrarily large body. It runs after
// routing, so e.Path() is the matched route pattern.
func requestBodyLimit(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		limit := bodyLimitForRoute(e.Path())
		req := e.Request()
		if limit < 0 || req.Body == nil || req.Body == http.NoBody {
			return next(e)
		}
		if req.ContentLength > limit {
			return e.JSON(http.StatusRequestEntityTooLarge, map[string]string{
				"error":   "PayloadTooLarge",
				"message": "request entity too large",
			})
		}
		// A body without a Content-Length (chunked) is cut off at the limit.
		req.Body = http.MaxBytesReader(e.Response(), req.Body, limit)
		return next(e)
	}
}
