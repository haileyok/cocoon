package server

import (
	"net/http"
	"strings"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

// cors lets pages on any origin call the server, as the reference PDS does. No
// answer allows credentials: a caller authenticates with a header it was given,
// never with the browser's cookies for this origin. The pages that do use
// those cookies get no CORS headers at all.
func cors(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		r, h := e.Request(), e.Response().Header()
		path := r.URL.Path
		if usesCookies(path) {
			return next(e)
		}
		h.Set("Access-Control-Allow-Origin", "*")
		if xrpc.IsOAuth(path) {
			// The provider sends these with every response, not only a
			// preflight's (oauth-provider/src/router/create-oauth-middleware.ts).
			h.Set("Access-Control-Allow-Methods", "*")
			h.Set("Access-Control-Allow-Headers", "Content-Type,DPoP")
			h.Set("Access-Control-Max-Age", "86400")
			if r.Method == http.MethodOptions {
				return e.NoContent(http.StatusOK)
			}
			return next(e)
		}
		if r.Method != http.MethodOptions {
			return next(e)
		}
		h.Set("Access-Control-Allow-Methods", "GET,HEAD,PUT,PATCH,POST,DELETE")
		// Named one by one, because "*" does not cover Authorization.
		addVary(h, "Access-Control-Request-Headers")
		if asked := r.Header.Get("Access-Control-Request-Headers"); asked != "" {
			h.Set("Access-Control-Allow-Headers", asked)
		}
		h.Set("Access-Control-Max-Age", "86400")
		return e.NoContent(http.StatusNoContent)
	}
}

// usesCookies reports whether path is a page that knows its visitor by a cookie.
func usesCookies(path string) bool {
	return path == "/account" || strings.HasPrefix(path, "/account/") || path == "/oauth/authorize" || strings.HasPrefix(path, "/oauth/authorize/")
}

// addVary tells caches that the response depends on the request header name.
func addVary(h http.Header, name string) {
	for _, value := range h.Values("Vary") {
		for have := range strings.SplitSeq(value, ",") {
			if have = strings.TrimSpace(have); have == "*" || strings.EqualFold(have, name) {
				return
			}
		}
	}
	h.Add("Vary", name)
}
