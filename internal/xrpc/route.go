package xrpc

import (
	"errors"
	"net/http"
	"strings"

	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/labstack/echo/v4"
)

const pathPrefix = "/xrpc/"

// Handle registers the handler of the method nsid, which must have a lexicon.
//
// It answers in the reference's order. The method's parameters are checked
// first, then auth runs, then a body is refused if the method takes none, then
// h runs. A handler of a method with JSON input calls Bind or ReadBody before
// anything else.
func Handle(e *echo.Echo, nsid string, h echo.HandlerFunc, auth ...echo.MiddlewareFunc) {
	m := lexicon.MethodFor(nsid)
	if m == nil {
		panic("xrpc: no lexicon for method " + nsid)
	}
	HandleMethod(e, m, h, auth...)
}

// HandleMethod is Handle for a method described by hand, for want of a
// lexicon. Its parameters are not checked.
func HandleMethod(e *echo.Echo, m *lexicon.Method, h echo.HandlerFunc, auth ...echo.MiddlewareFunc) {
	if m.Subscription {
		// It reports bad parameters in its own stream.
		e.GET(pathPrefix+m.NSID, h, auth...)
		return
	}
	if m.Encoding == "" {
		h = refuseBody(h)
	}
	h = writeErrors(h)
	mws := append([]echo.MiddlewareFunc{CheckParams(m)}, auth...)
	verb := http.MethodGet
	if m.Procedure {
		verb = http.MethodPost
	}
	e.Add(verb, pathPrefix+m.NSID, h, mws...)
}

// writeErrors answers with the *Error a handler returns. Left to echo's error
// handler it would get the same answer, but the request log and the metrics,
// which know only echo's errors, would count it as a 500.
func writeErrors(h echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		err := h(e)
		var xe *Error
		if err != nil && !e.Response().Committed && errors.As(err, &xe) {
			return Write(e, err)
		}
		return err
	}
}

func refuseBody(h echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		if err := CheckNoBody(e.Request()); err != nil {
			return Write(e, err)
		}
		return h(e)
	}
}

// CompleteRoutes adds what express gives the reference's routes and echo does
// not, for every route registered so far. Call it last.
//
//   - A GET route answers HEAD too.
//   - An XRPC method refuses the other verb, which would otherwise match a
//     catch-all route and be proxied.
//   - A method's name matches whatever its case.
//   - A path that cannot name a method is refused.
func CompleteRoutes(e *echo.Echo) {
	methods := map[string]*route{}
	for _, r := range e.Routes() {
		if r.Method == http.MethodGet {
			c := e.NewContext(nil, nil)
			e.Router().Find(http.MethodGet, r.Path, c)
			e.HEAD(r.Path, c.Handler())
		}
		nsid, ok := strings.CutPrefix(r.Path, pathPrefix)
		if !ok || !ValidName(nsid) || r.Method != http.MethodGet && r.Method != http.MethodPost {
			continue
		}
		key := strings.ToLower(r.Path)
		if methods[key] == nil {
			m := lexicon.MethodFor(nsid)
			methods[key] = &route{path: r.Path, subscription: m != nil && m.Subscription}
		}
		if r.Method == http.MethodGet {
			methods[key].get = true
		} else {
			methods[key].post = true
		}
	}
	// Judging the path has to come before routing. Answering comes after the
	// other middlewares, so that a refusal has CORS headers and is counted.
	e.Pre(judgePath(methods))
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(e echo.Context) error {
			if message, ok := e.Get(refusalKey).(string); ok {
				return InvalidRequest(e, message)
			}
			return next(e)
		}
	})
}

type route struct {
	path         string
	get, post    bool
	subscription bool // served to websockets only
}

const refusalKey = "xrpc.refusal"

const originalURIKey = "xrpc.originalURI"

// OriginalURI is the path and query the client sent, which is what its DPoP
// proof names. It differs from the request's URL if the path was normalized.
func OriginalURI(e echo.Context) string {
	if uri, ok := e.Get(originalURIKey).(string); ok {
		return uri
	}
	return e.Request().URL.String()
}

// judgePath gives a method its canonical name, so that whatever goes by the path
// after this (routing, scopes, protected methods) sees one form of it, and
// notes why a request cannot be served. Nothing before it may change the path.
func judgePath(methods map[string]*route) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(e echo.Context) error {
			r := e.Request()
			path := r.URL.EscapedPath()
			name, ok := strings.CutPrefix(path, pathPrefix)
			if !ok {
				return next(e)
			}
			name = strings.TrimSuffix(name, "/") // one may follow a name
			path = pathPrefix + name
			m := methods[strings.ToLower(path)]
			if m != nil {
				path = m.path
			}
			verb := r.Method
			switch {
			case name == "_health" && (verb == http.MethodGet || verb == http.MethodHead):
			case !ValidName(name):
				e.Set(refusalKey, "invalid xrpc path")
			case m == nil || m.subscription:
			case verb == http.MethodPost && !m.post:
				e.Set(refusalKey, "Incorrect HTTP method (POST) expected GET")
			case (verb == http.MethodGet || verb == http.MethodHead) && !m.get:
				e.Set(refusalKey, "Incorrect HTTP method ("+verb+") expected POST")
			}
			if r.URL.Path != path {
				e.Set(originalURIKey, r.URL.String())
				// Echo routes by the request it was called with, so a copy of
				// it would not do.
				u := *r.URL
				u.Path, u.RawPath = path, ""
				r.URL = &u
			}
			return next(e)
		}
	}
}

// ValidName reports whether name can be a method's in a path. It is
// xrpc-server's extractUrlNsid: letters and digits, with single dots and
// hyphens between them.
func ValidName(name string) bool {
	if len(name) < 2 {
		return false
	}
	separated := true // the next character has to be a letter or a digit
	for i := range len(name) {
		switch c := name[i]; {
		case c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
			separated = false
		case (c == '-' || c == '.') && !separated:
			separated = true
		default:
			return false
		}
	}
	return !separated
}
