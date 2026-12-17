package server

import (
	"errors"
	"fmt"
	"net/url"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/labstack/echo/v4"
)

// Space queries check their query params before they authenticate the
// request, as the reference PDS does: its XRPC server validates a method's
// params against the method's lexicon and only then runs the method's auth.
// A request with bad params therefore fails with InvalidRequest whether or
// not it carries credentials, and an unauthenticated request to a method
// this PDS serves gets a different answer from one to a method it does not.
//
// The checks cover what the lexicons declare: required params, string
// formats, integer ranges and booleans. Checks that the lexicons do not
// declare, such as cursor syntax, stay in the handlers and run after auth,
// as in the reference. The handlers still parse their own params.

// paramCheck checks one query param.
type paramCheck func(q url.Values) error

// spaceQueryParams holds the param checks of each space query, from the
// method's lexicon.
var spaceQueryParams = map[string][]paramCheck{
	"com.atproto.space.exportSpaceMeta":    {spaceRefParam("space")},
	"com.atproto.space.getBlob":            {spaceRefParam("space"), didParam("repo"), cidParam("cid")},
	"com.atproto.space.getDelegationToken": {spaceRefParam("space")},
	"com.atproto.space.getLatestCommit":    {spaceRefParam("space"), didParam("repo")},
	"com.atproto.space.getRecord":          {spaceRefParam("space"), didParam("repo"), nsidParam("collection", true), rkeyParam("rkey")},
	"com.atproto.space.getRepo":            {spaceRefParam("space"), didParam("repo")},
	"com.atproto.space.getSpace":           {spaceRefParam("space")},
	"com.atproto.space.listBlobs":          {spaceRefParam("space"), didParam("repo"), limitParam(1, 1000)},
	"com.atproto.space.listRecords":        {spaceRefParam("space"), didParam("repo"), nsidParam("collection", false), limitParam(1, 1000), boolParam("excludeValues")},
	"com.atproto.space.listRepoOps":        {spaceRefParam("space"), didParam("repo"), tidParam("since"), limitParam(1, 1000), boolParam("excludeValues")},
	"com.atproto.space.listSpaces":         {optionalDIDParam("spaceDid"), nsidParam("spaceType", false), limitParam(1, 100)},
	"com.atproto.space.listWriters":        {spaceRefParam("space"), limitParam(1, 1000)},
	"com.atproto.memberspace.listMembers":  {spaceRefParam("space"), limitParam(1, 1000)},
}

// spaceParamsMiddleware checks a space query's params before the middlewares
// after it run. It panics for a method without an entry in
// spaceQueryParams. TestSpaceQueryParamsCoverEveryQuery checks that every
// space query lexicon has an entry and that every space GET route runs the
// checks.
func spaceParamsMiddleware(nsid string) echo.MiddlewareFunc {
	checks, ok := spaceQueryParams[nsid]
	if !ok {
		panic(fmt.Sprintf("no param checks for space query %s", nsid))
	}
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(e echo.Context) error {
			q := e.QueryParams()
			for _, check := range checks {
				if err := check(q); err != nil {
					return writeSpaceResult(e, nil, paramsError(nsid, err))
				}
			}
			return next(e)
		}
	}
}

// paramsError names the method in a param error, in the form the
// reference's params verifier uses.
func paramsError(nsid string, err error) error {
	var xe *xrpcError
	if errors.As(err, &xe) {
		return errInvalid(xe.Name, "Invalid %s params: %s", nsid, xe.Message)
	}
	return err
}

func spaceRefParam(name string) paramCheck {
	return func(q url.Values) error {
		_, err := parseSpaceParam(name, q.Get(name))
		return err
	}
}

func didParam(name string) paramCheck {
	return func(q url.Values) error {
		_, err := parseDIDParam(name, q.Get(name))
		return err
	}
}

func optionalDIDParam(name string) paramCheck {
	return func(q url.Values) error {
		if q.Get(name) == "" {
			return nil
		}
		_, err := parseDIDParam(name, q.Get(name))
		return err
	}
}

func nsidParam(name string, required bool) paramCheck {
	return func(q url.Values) error {
		_, err := parseNSIDParam(name, q.Get(name), required)
		return err
	}
}

func rkeyParam(name string) paramCheck {
	return func(q url.Values) error {
		_, err := parseRkeyParam(name, q.Get(name), true)
		return err
	}
}

func tidParam(name string) paramCheck {
	return func(q url.Values) error {
		_, err := parseTIDParam(name, q.Get(name))
		return err
	}
}

func cidParam(name string) paramCheck {
	return func(q url.Values) error {
		v := q.Get(name)
		if v == "" {
			return errInvalid("", "Params must have the property %q", name)
		}
		if _, err := cidutil.DecodeKey(v); err != nil {
			return errInvalid("", "%s must be a valid cid", name)
		}
		return nil
	}
}

func limitParam(lo, hi int) paramCheck {
	return func(q url.Values) error {
		_, err := parseLimitParam(q.Get("limit"), lo, lo, hi)
		return err
	}
}

func boolParam(name string) paramCheck {
	return func(q url.Values) error {
		if _, err := parseBoolParam(q.Get(name)); err != nil {
			return errInvalid("", "%s must be a boolean", name)
		}
		return nil
	}
}
