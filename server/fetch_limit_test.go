package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
)

// fetchFrom counts n documents for the client at ip.
func fetchFrom(s *Server, ip string, n int) {
	for range n {
		s.fetchLimits.countClient(fetchRule, "", ip, s.limitNow())
	}
}

// Requests without a login can name anyone as their issuer, whose document has to be
// fetched then. An address gets as many as it has requests in the reference.
func TestFetchLimit(t *testing.T) {
	fetched := 0
	s, _ := documentServer(t, func(host string) string { fetched++; return `{"id":"did:web:` + host + `"}` })
	now := time.Unix(1_800_000_000, 0)
	s.limitClock = func() time.Time { return now }
	key := newK256Key(t)
	send := func(kind, ip, host string) *httptest.ResponseRecorder {
		did := "did:web:" + host
		var r *http.Request
		if kind == "read" {
			ref := space.Ref{Authority: atmos.DID(did).String(), Type: "com.example.board", Skey: "self"}
			credential, err := space.CreateSpaceToken(space.TokenCredential, space.CreateTokenOpts{Iss: did, Sub: ref.String(), KeyID: key.PublicKey().DIDKey()}, key)
			if err != nil {
				t.Fatal(err)
			}
			r = httptest.NewRequest("GET", "/xrpc/com.atproto.space.listRecords?space="+ref.String()+"&repo="+did, nil)
			r.Header.Set("Authorization", space.CredentialScheme+" "+credential)
		} else {
			token := mintServiceAuthToken(t, key.Bytes(), did, s.config.Did, "com.atproto.space."+kind, now.Add(time.Minute))
			r = httptest.NewRequest("POST", "/xrpc/com.atproto.space."+kind, strings.NewReader("{}"))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer "+token)
		}
		r.RemoteAddr = ip + ":1"
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w
	}
	for i, kind := range []string{"read", "notifyRepoUpdate", "notifyCredentialsRevoked"} {
		ip, other := fmt.Sprintf("192.0.2.%d", 1+i), fmt.Sprintf("198.51.100.%d", 1+i)
		expect := func(when string, w *httptest.ResponseRecorder, limited bool, want int) {
			t.Helper()
			if limited != (w.Code == 429) || limited && (!strings.Contains(w.Body.String(), `"error":"RateLimitExceeded","message":"Rate Limit Exceeded"`) || w.Header().Get("Retry-After") != "300") ||
				!limited && (w.Code != 401 || w.Header().Get("RateLimit-Limit") != "") {
				t.Errorf("%s, %s: %d %s %v", kind, when, w.Code, w.Body, w.Header())
			}
			if fetched != want {
				t.Errorf("%s, %s: %d documents fetched, want %d", kind, when, fetched, want)
			}
			fetched = 0
		}
		fetchFrom(s, ip, 2999)
		host := func(n int) string { return fmt.Sprintf("n%d.example.com", 10*i+n) }
		expect("the 3,000th", send(kind, ip, host(1)), false, 1)
		expect("one more", send(kind, ip, host(2)), true, 0)
		expect("one that is known", send(kind, ip, host(1)), false, 0)
		expect("another address", send(kind, other, host(2)), false, 1)
		now = now.Add(5 * time.Minute)
		expect("after five minutes", send(kind, ip, host(3)), false, 1)
	}
}

// The documents of apps count as well, and the accounts' that ask for a credential.
func TestFetchLimitForCredentials(t *testing.T) {
	a := newAttestNet(t)
	s := a.authority.s
	s.passport = identity.NewPassport(a.net.http, identity.NewMemCache(100), identity.WithPlcURL(a.net.dir.srv.URL))
	now := time.Now()
	s.limitClock = func() time.Time { return now }
	app := a.net.newMockClientApp(clientAppOpts{})
	app.installOn(a.authority)
	sp := createSpace(t, a.alice, spaceOpts{members: []*actor{a.dan}, policy: memberPolicy(map[string]any{"allowedApps": []string{a.app.clientID, app.clientID}})})
	mustOK(t, a.attestExchange(t, sp, a.app.attest(t, a.hostAud(), attestOpts{})))

	fetchFrom(s, "127.0.0.1", 3000)
	mustOK(t, a.attestExchange(t, sp, a.app.attest(t, a.hostAud(), attestOpts{}))) // all known
	limited := func(what string, r xres) {
		t.Helper()
		if r.status != 429 || r.errName() != "RateLimitExceeded" || r.header.Get("RateLimit-Limit") != "3000" || r.header.Get("Retry-After") != "300" {
			t.Errorf("%s: %d %s %v", what, r.status, r.raw, r.header)
		}
	}
	limited("another app", a.attestExchange(t, sp, app.attest(t, a.hostAud(), attestOpts{})))

	// With room for one, the app's metadata is fetched, but not its keys.
	now = now.Add(5 * time.Minute)
	fetchFrom(s, "127.0.0.1", 2999)
	limited("an app's keys", a.attestExchange(t, sp, app.attest(t, a.hostAud(), attestOpts{})))

	s.passport.BustDoc(t.Context(), a.dan.did)
	limited("the account", a.attestExchange(t, sp, a.app.attest(t, a.hostAud(), attestOpts{})))
}

// Echo uses a context again for another request once the one it was for has ended. What a
// limit is asked after that, by work that goes on, must not reach the other request.
func TestFetchLimitAskedAfterItsRequest(t *testing.T) {
	s, _, _ := limitsServer(t)
	setLimit(t, &clientFetchLimit, 1)
	origin := serveClientDocs(t, http.NotFoundHandler())
	begin := func(e echo.Context, ip string) *httptest.ResponseRecorder {
		r, w := httptest.NewRequest("GET", "/", nil), httptest.NewRecorder()
		r.RemoteAddr = ip + ":1"
		e.Reset(r, w)
		return w
	}
	const first, second = "192.0.2.1", "192.0.2.2"
	fetchFrom(s, first, 2999)
	e := s.echo.NewContext(nil, nil)
	begin(e, first)
	late := s.limitFetches(e)
	var lateClient context.Context
	if err := s.limitClientFetches(func(e echo.Context) error { lateClient = e.Request().Context(); return nil })(e); err != nil {
		t.Fatal(err)
	}

	w := begin(e, second)
	if err := untrusted.MayFetch(late); err != nil {
		t.Errorf("the 3,000th of the first address: %v", err)
	}
	err := untrusted.MayFetch(late)
	if err == nil {
		t.Error("the first address got one more")
	}
	if len(w.Header()) != 0 {
		t.Errorf("the other request's answer got %v", w.Header())
	}
	if st := s.fetchLimits.countClient(fetchRule, "", second, s.limitNow()); st.remaining != 2999 {
		t.Errorf("the other address has %d left", st.remaining)
	}
	// Its own request is told.
	w = begin(e, first)
	if err := xrpc.Write(e, tooManyFetches(err)); err != nil {
		t.Fatal(err)
	}
	if h := w.Header(); w.Code != 429 || h.Get("Retry-After") != "300" || h.Get("RateLimit-Limit") != "3000" || h.Get("RateLimit-Remaining") != "0" || h.Get("RateLimit-Policy") != "3000;w=300" {
		t.Errorf("%d %v", w.Code, h)
	}

	begin(e, second)
	if _, err := s.oauthProvider.ClientManager.GetClient(lateClient, origin+"/late.json"); err == nil || errors.Is(err, client.ErrFetchLimit) {
		t.Fatal(err)
	}
	if s.oauthLimits.allow(clientFetchLimit, "fetch", first, s.limitNow()) {
		t.Error("a late fetch of an app's document didn't count for the first address")
	}
	if !s.oauthLimits.allow(clientFetchLimit, "fetch", second, s.limitNow()) {
		t.Error("it counted for the other address")
	}
}
