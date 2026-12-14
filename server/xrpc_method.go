package server

import (
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/labstack/echo/v4"
)

// xrpcMethod returns the XRPC method the request was routed to. It accepts only
// a plain NSID path. Echo routes on the raw path when one is set, so refusing
// anything percent-encoded means the name checked here is the name that is
// served (or proxied).
func xrpcMethod(e echo.Context) (string, bool) {
	u := e.Request().URL
	if u.RawPath != "" {
		return "", false
	}
	method, ok := strings.CutPrefix(u.Path, "/xrpc/")
	if !ok {
		return "", false
	}
	if _, err := syntax.ParseNSID(method); err != nil {
		return "", false
	}
	return method, true
}

// isChatMethod matches the chat.bsky namespace case-insensitively, as the
// reference PDS does, so a case-mutated name can't slip past transition:generic.
func isChatMethod(lxm string) bool {
	return strings.HasPrefix(strings.ToLower(lxm), "chat.bsky.")
}
