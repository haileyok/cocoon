package xrpc

import (
	"maps"

	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/labstack/echo/v4"
)

const paramsKey = "xrpc.params"

// GetParams returns the request's query parameters for the method nsid, after
// checking them against its lexicon. If they are not what it declares the error
// is a 400 to pass to Write.
func GetParams(e echo.Context, nsid string) (*lexicon.Params, error) {
	if p, ok := e.Get(paramsKey).(*lexicon.Params); ok && p.Method().NSID == nsid {
		return p, nil
	}
	m := lexicon.MethodFor(nsid)
	if m == nil {
		panic("xrpc: no lexicon for method " + nsid)
	}
	return parseParams(e, m)
}

func parseParams(e echo.Context, m *lexicon.Method) (*lexicon.Params, error) {
	p, err := m.ParseParams(e.Request().URL.RawQuery)
	if err != nil {
		return nil, ErrInvalidRequest(err.Error())
	}
	return p, nil
}

// CheckParams is a middleware that refuses a request whose parameters are
// wrong before anything after it runs, authentication included: the reference
// validates parameters first. GetParams in the handler then returns what was
// parsed here.
//
// It also rewrites a query that others would read differently (see
// lexicon.PlainQuery), so that e.QueryParam names the same value as GetParams to
// whatever comes after. A check that uses one and a handler that uses the other
// would otherwise let "did=&did=X" through, as none to the first and X to the
// second.
func CheckParams(m *lexicon.Method) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(e echo.Context) error {
			p, err := parseParams(e, m)
			if err != nil {
				return Write(e, err)
			}
			e.Set(paramsKey, p)
			sent := e.Request().URL.RawQuery
			if q := lexicon.PlainQuery(sent); q != sent {
				setQuery(e, q)
			}
			return next(e)
		}
	}
}

// setQuery replaces the request's query. e.QueryParam parses the query when it
// is first called and keeps the result, so changing the URL is not enough once
// something has called it.
func setQuery(e echo.Context, query string) {
	r := e.Request()
	if e.Get(originalURIKey) == nil {
		e.Set(originalURIKey, r.URL.String())
	}
	u := *r.URL
	u.RawQuery = query
	r.URL = &u
	kept := e.QueryParams()
	clear(kept)
	maps.Copy(kept, u.Query())
}
