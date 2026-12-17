package server

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/labstack/echo/v4"
)

// maxUpstreamErrorBytes bounds how much of a failed response is read for its
// error name and message. A success is streamed and has no such limit.
const maxUpstreamErrorBytes = 64 << 10

// proxyError is why a request could not be proxied, or what the service
// answered it with, in the form the client gets.
type proxyError struct {
	status        int
	name, message string // left out of the body when empty
	cause         error  // for the log only
	// header is the service's response header, if it answered.
	header http.Header
	// raw is the service's body when only the client can decode it.
	raw []byte
}

func (e *proxyError) Error() string {
	msg := fmt.Sprintf("%d %s: %s", e.status, e.name, e.message)
	if e.cause != nil {
		msg += ": " + e.cause.Error()
	}
	return msg
}

func (e *proxyError) Unwrap() error { return e.cause }

func (e *proxyError) because(cause error) *proxyError {
	e.cause = cause
	return e
}

// unreachable is a service that did not answer.
func unreachable(cause error) *proxyError {
	return &proxyError{status: http.StatusBadGateway, name: "UpstreamFailure", message: "Upstream service unreachable", cause: cause}
}

// upstreamErrorNames are the reference's names for statuses without a usable
// XRPC error body, by the status the client gets.
var upstreamErrorNames = map[int][2]string{
	http.StatusBadRequest:            {"InvalidRequest", "Invalid Request"},
	http.StatusUnauthorized:          {"AuthenticationRequired", "Authentication Required"},
	http.StatusForbidden:             {"Forbidden", "Forbidden"},
	http.StatusNotFound:              {"XRPCNotSupported", "XRPC Not Supported"},
	http.StatusNotAcceptable:         {"NotAcceptable", "Not Acceptable"},
	http.StatusRequestEntityTooLarge: {"PayloadTooLarge", "Payload Too Large"},
	http.StatusUnsupportedMediaType:  {"UnsupportedMediaType", "Unsupported Media Type"},
	http.StatusTooManyRequests:       {"RateLimitExceeded", "Rate Limit Exceeded"},
	http.StatusNotImplemented:        {"MethodNotImplemented", "Method Not Implemented"},
	http.StatusBadGateway:            {"UpstreamFailure", "Upstream Failure"},
	http.StatusServiceUnavailable:    {"NotEnoughResources", "Not Enough Resources"},
	http.StatusGatewayTimeout:        {"UpstreamTimeout", "Upstream Timeout"},
}

var jsonContentType = regexp.MustCompile(`(?i)application/(?:\w+\+)?json`)

// readUpstreamError turns a response of 400 or more into the error the client
// gets. Services and the proxies in front of them also answer with HTML, so
// the body is built anew from the error and message it has, if any.
func readUpstreamError(resp *http.Response) *proxyError {
	e := &proxyError{status: resp.StatusCode, header: resp.Header}
	if e.status == http.StatusInternalServerError {
		e.status = http.StatusBadGateway // the failure is the service's, not ours
	}
	limited := io.LimitReader(resp.Body, maxUpstreamErrorBytes+1)
	if contentType := resp.Header.Get("Content-Type"); contentType == "" || jsonContentType.MatchString(contentType) {
		body, err := io.ReadAll(limited)
		if err == nil && len(body) <= maxUpstreamErrorBytes {
			var known bool
			if body, known = decodeUpstreamBody(body, resp.Header.Get("Content-Encoding"), maxUpstreamErrorBytes); !known {
				// The client asked for this encoding and can read it.
				e.raw = body
				return e
			}
			var fields map[string]any
			if json.Unmarshal(body, &fields) == nil {
				e.name, _ = fields["error"].(string)
				e.message, _ = fields["message"].(string)
			}
		}
	} else if resp.ContentLength >= 0 && resp.ContentLength <= maxUpstreamErrorBytes {
		_, _ = io.Copy(io.Discard, limited) // so that the connection can be used again
	}
	defaults := upstreamErrorNames[e.status]
	if e.name == "" {
		e.name = defaults[0]
	}
	if e.message == "" {
		e.message = defaults[1]
	}
	return e
}

// decodeUpstreamBody undoes a body's Content-Encoding. known is false, and the
// body unchanged, for an encoding it can't undo. A body that is broken or
// decodes to more than limit bytes comes back empty.
func decodeUpstreamBody(body []byte, encoding string, limit int64) (decoded []byte, known bool) {
	var r io.Reader
	var err error
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return body, true
	case "gzip", "x-gzip":
		r, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate":
		r, err = zlib.NewReader(bytes.NewReader(body))
	default:
		return body, false
	}
	if err != nil {
		return nil, true
	}
	decoded, err = io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(decoded)) > limit {
		return nil, true
	}
	return decoded, true
}

// writeProxyError answers a request that could not be proxied. A client's
// mistake and a service's own error are only worth a debug log; a service we
// can't reach or resolve is ours to look into.
func (s *Server) writeProxyError(e echo.Context, err error) error {
	if errors.Is(e.Request().Context().Err(), context.Canceled) {
		return helpers.ServerError(e, nil) // which answers 499: the client went away
	}
	var failed *proxyError
	answered := errors.As(err, &failed)
	level, message := slog.LevelDebug, "request not proxied"
	if !answered || (failed.header == nil && failed.status >= 500) {
		level, message = slog.LevelError, "could not proxy request"
	}
	s.logger.Log(e.Request().Context(), level, message, "name", "proxy",
		"path", e.Request().URL.Path, "atproto_proxy", e.Request().Header.Get("atproto-proxy"), "error", err)
	if !answered {
		return writeXRPCError(e, http.StatusInternalServerError, "InternalServerError", "Internal Server Error")
	}
	if failed.raw != nil {
		e.Response().Header().Set("Content-Encoding", failed.header.Get("Content-Encoding"))
		return e.Blob(failed.status, echo.MIMEApplicationJSON, failed.raw)
	}
	return writeXRPCError(e, failed.status, failed.name, failed.message)
}
