package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/outbound"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/scopes"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
)

func errInvalid(name, format string, args ...any) *xrpc.Error {
	return xrpc.NewError(http.StatusBadRequest, name, fmt.Sprintf(format, args...))
}

func errForbidden(format string, args ...any) *xrpc.Error {
	return xrpc.NewError(http.StatusForbidden, "Forbidden", fmt.Sprintf(format, args...))
}

func errAuthRequired(name, format string, args ...any) *xrpc.Error {
	return xrpc.NewError(http.StatusUnauthorized, name, fmt.Sprintf(format, args...))
}

var (
	errSpaceNotFound = func() *xrpc.Error { return errInvalid("SpaceNotFound", "Space not found") }
)

// writeSpaceResult writes a handler's result: an error, a nil body (an empty
// 200), or a JSON body.
func writeSpaceResult(e echo.Context, body any, err error) error {
	if err != nil {
		return xrpc.Write(e, err)
	}
	if body == nil {
		return e.NoContent(http.StatusOK)
	}
	return e.JSON(http.StatusOK, body)
}

// writeSpaceJSON answers with the JSON that build appends to b, or with its
// error. What build does to the headers before it fails, stays.
func writeSpaceJSON(e echo.Context, build func(b []byte) ([]byte, error)) error {
	var failed error
	err := xrpc.JSONFrom(e, func(b []byte) ([]byte, error) {
		b, failed = build(b)
		return b, failed
	})
	if failed != nil {
		return xrpc.Write(e, failed)
	}
	return err
}

// toSpaceRef parses a space-ref that a lexicon has checked. The lexicon lets one
// carry a fragment, which names no space.
func toSpaceRef(v string) (space.Ref, error) {
	ref, err := space.ParseRef(v)
	if err != nil {
		return space.Ref{}, errInvalid("InvalidSpaceUri", "Not a space uri: %s", v)
	}
	return ref, nil
}

var tidClock struct {
	sync.Mutex
	last string
}

// nextTID returns a TID after both now and prev, and after every TID this
// process has handed out.
func nextTID(prev string) string {
	tidClock.Lock()
	defer tidClock.Unlock()
	t := atmos.NewTIDNow(0)
	for _, floor := range []string{prev, tidClock.last} {
		if floor == "" {
			continue
		}
		if f, err := atmos.ParseTID(floor); err == nil && t.String() <= floor {
			t = atmos.NewTIDFromInteger(f.Integer() + 1)
		}
	}
	tidClock.last = t.String()
	return tidClock.last
}

const isoLayout = "2006-01-02T15:04:05.000Z"

func nowISO() string { return isoTime(time.Now()) }

// isoTime formats a time as the datetime strings the space tables compare.
func isoTime(t time.Time) string { return t.UTC().Format(isoLayout) }

// spaceAuth is an authenticated caller of a space method.
type spaceAuth struct {
	did  string
	repo *models.RepoActor
	// oauth is set for an OAuth session, whose grants are checked; a legacy
	// session has no grants to check.
	oauth  bool
	scopes []string
	// credential is set for a space credential (no account).
	credential *spaceCredentialAuth
	// admin is set for the admin password (no account), which only the space
	// reads take.
	admin bool
}

// spaceCredentialAuth is a verified space credential presented with a request
// signature.
type spaceCredentialAuth struct {
	Space    string
	Audience string
	Issuer   string
	Jti      string
	Exp      int64
	KeyID    string
}

// accountAuth returns the account behind a request authenticated by the
// session middlewares. Only access sessions (legacy or OAuth) act as an
// account here; refresh and service tokens do not.
func accountAuth(e echo.Context) (*spaceAuth, error) {
	kind, _ := e.Get("credentialKind").(credentialKind)
	repo, _ := e.Get("repo").(*models.RepoActor)
	if repo == nil {
		return nil, errAuthRequired("", "Authentication Required")
	}
	switch kind {
	case credentialLegacyAccess:
		return &spaceAuth{did: repo.Repo.Did, repo: repo}, nil
	case credentialOAuth:
		sc, _ := e.Get("scopes").([]string)
		return &spaceAuth{did: repo.Repo.Did, repo: repo, oauth: true, scopes: sc}, nil
	}
	return nil, errAuthRequired("InvalidToken", "Bad token scope")
}

// spacePermissions resolves an OAuth session's space grants: "self"
// authorities resolve to the user.
func (a *spaceAuth) spacePermissions() []*scopes.SpacePermission {
	var out []*scopes.SpacePermission
	for _, raw := range a.scopes {
		if p := scopes.ParseSpacePermission(raw); p != nil {
			out = append(out, p.WithResolvedAuthority(a.did))
		}
	}
	return out
}

// assertSpace checks an OAuth session's grants cover an operation. Legacy
// sessions carry no grants and pass.
func (a *spaceAuth) assertSpace(m scopes.SpaceMatch) error {
	if !a.oauth {
		return nil
	}
	for _, p := range a.spacePermissions() {
		if p.Matches(m) {
			return nil
		}
	}
	return xrpc.NewError(http.StatusForbidden, "ScopeMissingError", `Missing required scope "`+scopes.SpaceScopeNeededFor(m)+`"`)
}

// assertSpaceRef checks a grant for an operation on a space.
func (a *spaceAuth) assertSpaceRef(ref space.Ref, m scopes.SpaceMatch) error {
	m.Type, m.Authority, m.Skey = ref.Type, ref.Authority, ref.Skey
	return a.assertSpace(m)
}

// assertSpaceRead lets an account read only its own repo in a space; reaching
// another member's repo takes a space credential. A missing repo and a repo
// the caller may not read get the same error. The admin reads any repo, as it
// does with the sync methods.
func assertSpaceRead(a *spaceAuth, ref space.Ref, repo string) error {
	if a.admin {
		return nil
	}
	if a.credential != nil {
		return assertCredentialSpace(a.credential, ref, repo)
	}
	if a.did != repo {
		return errInvalid("RepoNotFound", "Could not find repo for DID: %s", repo)
	}
	return a.assertSpaceRef(ref, scopes.SpaceMatch{Action: "read_self"})
}

func assertCredentialSpace(c *spaceCredentialAuth, ref space.Ref, audience string) error {
	if audience == "" {
		audience = ref.Authority
	}
	if c.Audience != audience {
		return errAuthRequired("BadSpaceAudience", "space audience does not match the request")
	}
	if c.Space != ref.String() {
		return errInvalid("InvalidCredential", "Credential is not scoped to this space")
	}
	return nil
}

func isSpaceSelfRead(a *spaceAuth, repo string) bool {
	return a.credential == nil && !a.admin && a.did == repo
}

// assertSpaceAuthority checks the caller governs the space (a space created on
// a PDS is anchored on its creator's own DID, so being its authority is a
// comparison against the space URI) and holds the grant for the operation.
func assertSpaceAuthority(a *spaceAuth, ref space.Ref, m scopes.SpaceMatch) error {
	if err := a.assertSpaceRef(ref, m); err != nil {
		return err
	}
	if ref.Authority != a.did {
		return errInvalid("NotAuthorized", "Not the space authority")
	}
	return nil
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

func trimDIDFragment(s string) string {
	if i := strings.IndexByte(s, '#'); i >= 0 {
		return s[:i]
	}
	return s
}

// spaceClient is the client for space requests to endpoints DID documents and
// syncers name. Unless overridden it refuses cleartext http, and private and
// loopback addresses.
func (s *Server) spaceClient() *http.Client {
	s.spaceHTTPOnce.Do(func() {
		if s.spaceHTTP == nil {
			s.spaceHTTP = outbound.WrapClient(httpsOnlyClient(helpers.NewSafeFetchClient()), outbound.ServiceSpace)
		}
	})
	return s.spaceHTTP
}

// uriPattern is the reference's isValidUri, the Lexicon "uri" format.
var uriPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:(?://)?[^\s\v\p{Z}\x{feff}/][^\s\v\p{Z}\x{feff}]*$`)

func isURI(s string) bool { return uriPattern.MatchString(s) }

// xrpcURL is where a service serves a method. As for the reference, that is at
// the root of the endpoint's origin: a path, query, fragment or password in
// the endpoint is ignored, so that both agree on where a syncer is.
func xrpcURL(endpoint, nsid string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("not a service endpoint: %q", endpoint)
	}
	return u.Scheme + "://" + u.Host + "/xrpc/" + nsid, nil
}

var errCleartextURL = errors.New("refusing to send a space request over cleartext http")

// httpsOnly refuses every request that is not https, redirects included. What
// spaces send holds bearer tokens: service auth in a header, or a syncer's
// registration token in the body.
type httpsOnly struct{ next http.RoundTripper }

func (t httpsOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, errCleartextURL
	}
	return t.next.RoundTrip(r)
}

func httpsOnlyClient(c *http.Client) *http.Client {
	out := *c
	if out.Transport == nil {
		out.Transport = http.DefaultTransport
	}
	out.Transport = httpsOnly{out.Transport}
	return &out
}
