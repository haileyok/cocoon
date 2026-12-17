package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/labstack/echo/v4"
)

// newRoutedTestServer is newTestServer with its routes, as Serve has them.
func newRoutedTestServer(t *testing.T) *Server {
	t.Helper()
	s := newTestServer(t)
	s.echo = echo.New()
	s.echo.Pre(removeTrailingSlash)
	s.echo.Validator = newTestValidator()
	s.addRoutes()
	return s
}

// TestRoutesRefuseTheWrongVerb sends every method the server has a route for
// with the other verb, signed in. Each has to be refused here. These used to
// match the service proxy's catch-all, which sent them to the AppView with a
// service token for the account.
func TestRoutesRefuseTheWrongVerb(t *testing.T) {
	s := newRoutedTestServer(t)
	account := s.createTestAccount(t, "alice.test")
	repo, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range s.echo.Routes() {
		nsid, ok := strings.CutPrefix(r.Path, "/xrpc/")
		if !ok || nsid == "*" || nsid == "_health" || r.Method == http.MethodHead {
			continue
		}
		if m := lexicon.MethodFor(nsid); m != nil && m.Subscription {
			continue // see TestSubscriptionByHTTP
		}
		get := r.Method == http.MethodGet
		n++
		other, want := http.MethodPost, "Incorrect HTTP method (POST) expected GET"
		if !get {
			other, want = http.MethodGet, "Incorrect HTTP method (GET) expected POST"
		}
		req := httptest.NewRequest(other, r.Path, nil)
		req.Header.Set("Authorization", "Bearer "+session.AccessToken)
		rec := httptest.NewRecorder()
		s.echo.ServeHTTP(rec, req)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s %s: %d %s", other, r.Path, rec.Code, rec.Body)
		}
	}
	if n < 80 {
		t.Fatalf("only %d methods checked", n)
	}
}

// TestEveryMethodChecksItsParams sends every query with required parameters,
// or bounded ones, without credentials and without them or out of bounds. The
// answer is about the parameters, because those are judged before auth.
func TestEveryMethodChecksItsParams(t *testing.T) {
	s := newRoutedTestServer(t)
	n := 0
	for _, r := range s.echo.Routes() {
		nsid, ok := strings.CutPrefix(r.Path, "/xrpc/")
		m := lexicon.MethodFor(nsid)
		if !ok || m == nil || m.Procedure || m.Subscription || r.Method != http.MethodGet ||
			strings.HasPrefix(nsid, "com.atproto.space.") || strings.HasPrefix(nsid, "com.atproto.memberspace.") {
			continue // TestSpaceQueryParamsCoverEveryQuery has those
		}
		for _, query := range []string{"", "limit=0"} {
			_, err := m.ParseParams(query)
			if err == nil {
				continue
			}
			n++
			rec := httptest.NewRecorder()
			s.echo.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, r.Path+"?"+query, nil))
			var body struct{ Error, Message string }
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if rec.Code != 400 || body.Error != "InvalidRequest" || body.Message != err.Error() {
				t.Errorf("%s?%s: %d %+v, want %q", nsid, query, rec.Code, body, err)
			}
		}
	}
	if n < 15 {
		t.Fatalf("only %d requests", n)
	}
}

// TestHead checks that GET routes answer HEAD, with getBlob's size.
func TestHead(t *testing.T) {
	s := newRoutedTestServer(t)
	account := s.createTestAccount(t, "alice.test")
	for path, want := range map[string]int{
		"/":             200,
		"/xrpc/_health": 200,
		"/robots.txt":   200,
		"/xrpc/com.atproto.server.describeServer":                                              200,
		"/xrpc/com.atproto.repo.listRecords?collection=app.bsky.feed.post&repo=" + account.Did: 200,
		"/xrpc/com.atproto.sync.getRepo?did=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa":                  400,
		"/xrpc/com.atproto.server.createSession":                                               400,
		"/xrpc/com.atproto.space.getSpace?space=x":                                             400,
		"/xrpc/com.atproto.sync.getLatestCommit?did=did:plc:aaaaaaaaaaaaaaaaa":                 400,
	} {
		rec := httptest.NewRecorder()
		s.echo.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, path, nil))
		if rec.Code != want {
			t.Errorf("HEAD %s: %d, want %d", path, rec.Code, want)
		}
	}
}

// TestServiceAuthTakesAFractionalExp checks that getServiceAuth's parameter
// check lets a fraction through, and nothing else that isn't an integer.
func TestServiceAuthTakesAFractionalExp(t *testing.T) {
	s := newRoutedTestServer(t)
	account := s.createTestAccount(t, "alice.test")
	repo, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	soon := strconv.FormatInt(time.Now().Add(30*time.Second).Unix(), 10)
	for exp, want := range map[string]int{soon: 200, soon + ".25": 200, soon + ".x": 400, "soon": 400} {
		req := httptest.NewRequest("GET", "/xrpc/com.atproto.server.getServiceAuth?aud=did:web:a.test&lxm=app.bsky.feed.getTimeline&exp="+exp, nil)
		req.Header.Set("Authorization", "Bearer "+session.AccessToken)
		rec := httptest.NewRecorder()
		s.echo.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("exp=%s: %d %s, want %d", exp, rec.Code, rec.Body, want)
		}
	}
}

// TestTrailingSlashes checks them with the middleware that the server has in
// front of its routes: one after a method's name is ignored, two are not.
func TestTrailingSlashes(t *testing.T) {
	s := newRoutedTestServer(t)
	account := s.createTestAccount(t, "alice.test")
	const status = "/xrpc/com.atproto.sync.getRepoStatus"
	for path, want := range map[string]int{status: 200, status + "/": 200, status + "//": 400, "/robots.txt/": 200, "/xrpc/_health/": 200} {
		rec := httptest.NewRecorder()
		s.echo.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path+"?did="+account.Did, nil))
		if rec.Code != want || want == 400 && !strings.Contains(rec.Body.String(), "invalid xrpc path") {
			t.Errorf("GET %s: %d %s, want %d", path, rec.Code, rec.Body, want)
		}
	}
}
