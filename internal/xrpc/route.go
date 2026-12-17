package xrpc

import (
	"net/http"

	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/labstack/echo/v4"
)

// Handle registers the handler of the method nsid, which must have a lexicon.
//
// It answers in the reference's order. The method's parameters are checked
// first, then auth runs, then a body is refused if the method takes none, then
// h runs. A handler of a method with JSON input calls Bind or ReadBody before
// anything else. A query answers HEAD as well as GET, and the wrong verb is
// refused here, before the service proxy could see it.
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
	path := "/xrpc/" + m.NSID
	if m.Encoding == "" && !m.Subscription {
		h = refuseBody(h)
	}
	mws := append([]echo.MiddlewareFunc{CheckParams(m)}, auth...)
	if m.Subscription {
		// The subscription reports bad parameters in its own stream.
		mws = auth
	}
	if m.Procedure {
		e.POST(path, h, mws...)
		wrongVerb := wrongVerb("POST")
		e.GET(path, wrongVerb)
		e.HEAD(path, wrongVerb)
		return
	}
	e.GET(path, h, mws...)
	e.HEAD(path, h, mws...)
	e.POST(path, wrongVerb("GET"))
}

func refuseBody(h echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		if err := CheckNoBody(e.Request()); err != nil {
			return Write(e, err)
		}
		return h(e)
	}
}

func wrongVerb(want string) echo.HandlerFunc {
	return func(e echo.Context) error {
		return Fail(e, http.StatusBadRequest, "InvalidRequest", "Incorrect HTTP method ("+e.Request().Method+") expected "+want)
	}
}
