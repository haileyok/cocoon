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

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

// maxUpstreamErrorBytes bounds how much of a failed response is read for its
// error name and message. A success is streamed and has no such limit.
const maxUpstreamErrorBytes = 64 << 10

// proxyError is why a request could not be proxied, or what the service
// answered it with, in the form the client gets.
type proxyError struct {
	status        int
	name, message string // if empty, the client gets the status's own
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
		return xrpc.InternalError(e, nil) // which answers 499: the client went away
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
		return xrpc.InternalError(e, nil)
	}
	if failed.raw != nil {
		e.Response().Header().Set("Content-Encoding", failed.header.Get("Content-Encoding"))
		return e.Blob(failed.status, "application/json; charset=utf-8", failed.raw)
	}
	answer := xrpc.NewError(failed.status, failed.name, failed.message)
	answer.Status = failed.status // NewError takes one over 599 for a mistake, but services send them
	return xrpc.Write(e, answer)
}
