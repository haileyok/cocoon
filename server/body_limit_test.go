package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/identity"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
)

// Every route that takes a body has to refuse one over its limit. A new one that
// is registered without a thought for that has to as well.
func TestEveryRouteLimitsItsBody(t *testing.T) {
	s := newRoutedTestServer(t)
	s.config.AdminPassword = "correct"
	account := s.createTestAccount(t, "alice.test")
	repo, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	// for the methods that take a service token
	key, err := atcrypto.ParsePrivateK256(account.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc(account.Did, docFor(account.Did, key.PublicKey())); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	readAll := func(e echo.Context) error {
		b, err := io.ReadAll(e.Request().Body)
		if err != nil {
			return err
		}
		return e.String(200, string(b))
	}
	s.echo.POST("/direct", readAll)
	s.echo.POST("/xrpc/com.example.direct", readAll)

	var unlimited []string
	n := 0
	for _, r := range s.echo.Routes() {
		if r.Method != http.MethodPost {
			continue
		}
		limit := bodyLimitForRoute(r.Path)
		if limit < 0 {
			unlimited = append(unlimited, strings.TrimPrefix(r.Path, "/xrpc/"))
			continue
		}
		n++
		service := "Bearer " + signServiceToken(t, account, s.config.Did, strings.TrimPrefix(r.Path, "/xrpc/"))
		for _, chunked := range []bool{false, true} {
			refused := false
			for _, auth := range []string{"", "Bearer " + session.RefreshToken, "Bearer " + session.AccessToken, "Basic YWRtaW46Y29ycmVjdA==", service} {
				body := &countingReader{r: io.LimitReader(zeroReader{}, limit+100_000)}
				req := httptest.NewRequest(http.MethodPost, r.Path, body)
				req.ContentLength = limit + 100_000
				if chunked {
					req.ContentLength = -1
				}
				req.Header.Set("Content-Type", "application/json")
				if auth != "" {
					req.Header.Set("Authorization", auth)
				}
				w := httptest.NewRecorder()
				s.echo.ServeHTTP(w, req)
				if body.n > limit+1 {
					t.Errorf("%s read %d bytes, over its limit of %d", r.Path, body.n, limit)
				}
				// A method that takes no body refuses any.
				refused = refused || w.Code == http.StatusRequestEntityTooLarge || body.n <= 1 && strings.Contains(w.Body.String(), "when none was expected")
			}
			if !refused {
				t.Errorf("%s (chunked: %v) never refused a body over %d bytes", r.Path, chunked, limit)
			}
		}
	}
	// The proxy streams a body to the AppView. The others have caps of their own.
	slices.Sort(unlimited)
	want := []string{"*", "/oauth/par", "/oauth/revoke", "/oauth/token", "com.atproto.repo.importRepo", "com.atproto.repo.uploadBlob", "com.atproto.space.importRepo", "com.atproto.space.importSpaceMeta"}
	if !slices.Equal(unlimited, want) {
		t.Errorf("routes without a limit here: %v, want %v", unlimited, want)
	}
	if n < 40 {
		t.Fatalf("only %d routes checked", n)
	}
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = '0'
	}
	return len(b), nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

// TestOauthEndpointRefusals checks that what the server itself refuses on an
// OAuth endpoint is in the form OAuth clients read.
func TestOauthEndpointRefusals(t *testing.T) {
	s := newRoutedTestServer(t)
	for _, tc := range []struct {
		method, path string
		size, status int
		want         string
	}{
		// A large body is refused by readOauthParams: see oauth_par_request_test.go.
		{"GET", "/oauth/token", 0, 405, `{"error":"invalid_request","error_description":"Method Not Allowed"}`},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(strings.Repeat("a", tc.size)))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		if w.Code != tc.status || w.Body.String() != tc.want || w.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%s %s: %d %s %v", tc.method, tc.path, w.Code, w.Body, w.Header())
		}
	}
}
