package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/oauth/constants"
)

// parRow is what PAR stored last.
func parRow(t *testing.T, s *Server) (parameters, clientAuth string) {
	t.Helper()
	if err := s.db.Raw(t.Context(), "SELECT parameters, client_auth FROM oauth_authorization_requests ORDER BY id DESC LIMIT 1", nil).
		Row().Scan(&parameters, &clientAuth); err != nil {
		t.Fatal(err)
	}
	return parameters, clientAuth
}

// Anyone can have a row written, so it must not be much larger than the request.
func TestParRowIsNoLargerThanTheRequest(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		attachOauthProvider(t, s)
		for _, c := range []string{"&", "<", ">", "a", "é"} {
			state := strings.Repeat(c, 60_000/len(c))
			body := `{"client_id":"http://localhost","response_type":"code","code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",` +
				`"code_challenge_method":"S256","redirect_uri":"http://127.0.0.1/","scope":"atproto","state":"` + state + `"}`
			if rec := pushParBody(t, s, "application/json", body); rec.Code != 201 {
				t.Fatalf("%d %s", rec.Code, rec.Body.String())
			}
			if stored, _ := parRow(t, s); len(stored) > len(body)+200 {
				t.Errorf("state of %q: a request of %d bytes left a row of %d", c, len(body), len(stored))
			}
			if got := latestAuthRequest(t, s); got.State == nil || *got.State != state {
				t.Errorf("state of %q reads back otherwise", c)
			}
		}
	})
}

// A client's credentials are for one request, and stay out of the database: the row, and
// the session that begins with it.
func TestClientAssertionIsNotStored(t *testing.T) {
	s, _ := endpointTestServer(t)
	cc := newConfidentialClient(t)
	form, _ := url.ParseQuery(parForm("https://example.com/callback"))
	form.Set("client_id", cc.id)
	form.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
	form.Set("client_assertion", cc.assertion(t, nil))
	proof := newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)
	if rec := pushPar(t, s, form, proof); rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	parameters, auth := parRow(t, s)
	if strings.Contains(parameters, "client_assertion") || strings.Contains(parameters, form.Get("client_assertion")) {
		t.Errorf("stored the assertion: %s", parameters)
	}
	if !strings.Contains(parameters, cc.id) || !strings.Contains(auth, "private_key_jwt") || !strings.Contains(auth, cc.jkt) {
		t.Errorf("stored parameters %s, auth %s: want the client and its key", parameters, auth)
	}
}

// Requests that nobody finished go within minutes, not with the hourly cleanup, and on a
// server that nobody signs in on the cleanup leaves the database alone.
func TestAbandonedAuthorizationRequestsGoWithinMinutes(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	ticks, done := make(chan time.Time), make(chan struct{})
	go func() { defer close(done); s.authorizationRequestCleanupRoutine(ctx, ticks) }()
	t.Cleanup(func() { cancel(); <-done })
	const longest = constants.ParExpiresIn + authorizationRequestPruneDelay + 2*authorizationRequestCleanupInterval
	// goneAfter is how long the cleanup takes to have deleted every request.
	goneAfter := func(from time.Time) time.Duration {
		for after := time.Duration(0); after < 3*time.Hour; after += authorizationRequestCleanupInterval {
			ticks <- from.Add(after)
			ticks <- from.Add(48 * time.Hour) // does nothing, but is taken only once the first is dealt with
			if len(authorizationRequestIDs(t, s)) == 0 {
				return after
			}
		}
		return -1
	}

	start := time.Now()
	insertPruneTestRequest(t, s, "of-an-earlier-run", false, start.Add(constants.ParExpiresIn))
	if d := goneAfter(start); d < constants.ParExpiresIn+authorizationRequestPruneDelay || d > longest {
		t.Errorf("what an earlier run left is gone after %s, want about %s", d, longest)
	}
	idle := start.Add(3 * time.Hour)
	insertPruneTestRequest(t, s, "nobody-looks", false, start)
	if d := goneAfter(idle); d != -1 {
		t.Errorf("an idle server's cleanup went to the database after %s", d)
	}
	if rec := pushParJSON(t, s, parParams()); rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if d := goneAfter(time.Now()); d < constants.ParExpiresIn+authorizationRequestPruneDelay || d > longest {
		t.Errorf("an abandoned request is gone after %s, want about %s", d, longest)
	}
}
