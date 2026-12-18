package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/oauth"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/provider"
)

// setLimit changes one of the OAuth limits for a test.
func setLimit(t *testing.T, l *rateLimit, limit int) {
	t.Helper()
	old := l.limit
	l.limit = limit
	t.Cleanup(func() { l.limit = old })
}

// limitsServer has a clock that the returned function moves.
func limitsServer(t *testing.T) (*Server, *testAccount, func(time.Duration)) {
	t.Helper()
	s, account := endpointTestServer(t)
	now := time.Now()
	s.limitClock = func() time.Time { return now }
	return s, account, func(d time.Duration) { now = now.Add(d) }
}

// parFrom pushes a valid request from ip, for cc or, if that is nil, for a public client.
func parFrom(t *testing.T, s *Server, ip string, cc *confidentialClient, edit func(url.Values)) *httptest.ResponseRecorder {
	t.Helper()
	redirect := "http://127.0.0.1/"
	if cc != nil {
		redirect = "https://example.com/callback"
	}
	form, _ := url.ParseQuery(parForm(redirect))
	if cc != nil {
		form.Set("client_id", cc.id)
		form.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
		form.Set("client_assertion", cc.assertion(t, nil))
	}
	if edit != nil {
		edit(form)
	}
	r := httptest.NewRequest(http.MethodPost, "/oauth/par", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("DPoP", newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil))
	r.RemoteAddr = ip + ":1234"
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w
}

func wantPars(t *testing.T, n int, par func() *httptest.ResponseRecorder) {
	t.Helper()
	for i := range n {
		if w := par(); w.Code != http.StatusCreated {
			t.Fatalf("request %d of %d: %d %s", i+1, n, w.Code, w.Body.String())
		}
	}
}

// wantLimited checks that a request is refused as over any limit of the OAuth endpoints.
func wantLimited(t *testing.T, what string, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "60" ||
		strings.TrimSpace(w.Body.String()) != `{"error":"invalid_request","error_description":"Rate Limit Exceeded"}` {
		t.Fatalf("%s: %d %q %s, want 429 with Retry-After", what, w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
}

// An app with a server has all its users sign in from one address, far more than 30 a minute.
func TestParFromAnAppsServer(t *testing.T) {
	s, _, _ := limitsServer(t)
	cc := newConfidentialClient(t)
	wantPars(t, 200, func() *httptest.ResponseRecorder { return parFrom(t, s, "198.51.100.1", cc, nil) })
}

// Whoever can't prove a key is counted by address, wherever in the minute, and whatever
// client it claims to be.
func TestParLimitForPublicClients(t *testing.T) {
	s, _, wait := limitsServer(t)
	n := 0
	public := func(ip string) func() *httptest.ResponseRecorder {
		return func() *httptest.ResponseRecorder {
			n++
			return parFrom(t, s, ip, nil, func(f url.Values) {
				f.Set("client_id", "http://localhost?"+url.Values{"redirect_uri": {fmt.Sprintf("http://127.0.0.1/%d", n)}}.Encode())
				f.Set("redirect_uri", fmt.Sprintf("http://127.0.0.1/%d", n))
			})
		}
	}
	wantPars(t, 30, public("198.51.100.1"))
	wantLimited(t, "one more", public("198.51.100.1")())
	wantPars(t, 1, public("198.51.100.2"))
	// An app that proves its key doesn't pay for its neighbours.
	cc := newConfidentialClient(t)
	wantPars(t, 1, func() *httptest.ResponseRecorder { return parFrom(t, s, "198.51.100.1", cc, nil) })
	// Claiming to be that app, without its key, is refused, and not as a public client.
	if w := parFrom(t, s, "198.51.100.3", cc, func(f url.Values) { f.Del("client_assertion"); f.Del("client_assertion_type") }); w.Code == http.StatusCreated {
		t.Errorf("a client with a key got through without it: %d %s", w.Code, w.Body.String())
	}
	wait(time.Minute)
	wantPars(t, 1, public("198.51.100.1"))
}

// An app that proves its key is counted by itself and by address: a domain gives anyone as
// many apps as they like.
func TestParLimitsForClientsWithAKey(t *testing.T) {
	setLimit(t, &parAddressLimit, 7)
	setLimit(t, &parClientLimit, 5)
	s, _, wait := limitsServer(t)
	one, two := newConfidentialClient(t), newConfidentialClient(t)
	from := func(ip string, cc *confidentialClient) func() *httptest.ResponseRecorder {
		return func() *httptest.ResponseRecorder { return parFrom(t, s, ip, cc, nil) }
	}
	wantPars(t, 5, from("198.51.100.1", one))
	wantLimited(t, "the app again", from("198.51.100.1", one)())
	wantLimited(t, "the app from elsewhere", from("198.51.100.2", one)())
	wantPars(t, 1, from("198.51.100.1", two)) // the seventh from there, with the one refused
	wantLimited(t, "another app from there", from("198.51.100.1", two)())
	wantPars(t, 4, from("198.51.100.2", two))
	wait(5 * time.Minute)
	wantPars(t, 1, from("198.51.100.1", one))
}

// Requests that nobody can use don't count for the app, or anyone could use up its share.
func TestParOfOthersDoesNotCountForTheClient(t *testing.T) {
	setLimit(t, &parClientLimit, 3)
	s, _, _ := limitsServer(t)
	cc := newConfidentialClient(t)
	assertion := cc.assertion(t, nil)
	again := func(f url.Values) { f.Set("client_assertion", assertion) }
	if w := parFrom(t, s, "198.51.100.1", cc, again); w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	for range 5 { // who has seen a request and sends its assertion once more
		if w := parFrom(t, s, "198.51.100.9", cc, again); w.Code == http.StatusCreated || w.Code == http.StatusTooManyRequests {
			t.Fatalf("a used assertion: %d %s", w.Code, w.Body.String())
		}
	}
	wantPars(t, 2, func() *httptest.ResponseRecorder { return parFrom(t, s, "198.51.100.1", cc, nil) })
}

// What the requests from one address leave in the database has a limit too.
func TestParLimitCountsBytes(t *testing.T) {
	setLimit(t, &parBytesLimit, 100_000)
	s, _, wait := limitsServer(t)
	cc := newConfidentialClient(t)
	large := func(ip string) func() *httptest.ResponseRecorder {
		return func() *httptest.ResponseRecorder {
			return parFrom(t, s, ip, cc, func(f url.Values) { f.Set("state", strings.Repeat("a", 40_000)) })
		}
	}
	// The third is over the limit only with what it adds itself.
	wantPars(t, 3, large("198.51.100.1"))
	before := len(authorizationRequestIDs(t, s))
	wantLimited(t, "120 KB later", large("198.51.100.1")())
	wantLimited(t, "a small one", parFrom(t, s, "198.51.100.1", cc, nil))
	if n := len(authorizationRequestIDs(t, s)); n != before {
		t.Errorf("a refused request was stored: %d rows, before %d", n, before)
	}
	wantPars(t, 1, large("198.51.100.2"))
	wait(5 * time.Minute)
	wantPars(t, 50, func() *httptest.ResponseRecorder { return parFrom(t, s, "198.51.100.1", cc, nil) })
}

// appSession stores a session of account with cc, which has no key if it has only an id, and
// returns a function that refreshes it from ip.
func appSession(t *testing.T, s *Server, account *testAccount, cc *confidentialClient, name string) (refresh func(ip string) *httptest.ResponseRecorder) {
	t.Helper()
	auth, _ := authorizationCodeFixture(t, s, account)
	id, clientAuth := "http://localhost", provider.ClientAuth{Method: "none"}
	if cc != nil {
		id = cc.id
	}
	hasKey := cc != nil && cc.jkt != ""
	if hasKey {
		clientAuth = provider.ClientAuth{Method: "private_key_jwt", Kid: "client-key", Alg: "ES256", Jkt: cc.jkt}
	}
	token := "refresh-" + name
	if err := s.db.Create(t.Context(), &provider.OauthToken{
		ClientId: id, ClientAuth: clientAuth, Sub: account.Did, Parameters: auth.Parameters,
		Code: "code-" + name, Token: "access-" + name, RefreshToken: token, ExpiresAt: time.Now().Add(-time.Hour),
	}, nil).Error; err != nil {
		t.Fatal(err)
	}
	return func(ip string) *httptest.ResponseRecorder {
		form := url.Values{"client_id": {id}, "grant_type": {"refresh_token"}, "refresh_token": {token}}
		if hasKey {
			form.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
			form.Set("client_assertion", cc.assertion(t, nil))
		}
		r := authorizationCodeRequest(t, s, form)
		r.RemoteAddr = ip + ":1234"
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		var out struct {
			RefreshToken string `json:"refresh_token"`
		}
		if json.Unmarshal(w.Body.Bytes(), &out) == nil && out.RefreshToken != "" {
			token = out.RefreshToken
		}
		return w
	}
}

// An app with a server keeps all its users signed in from one address. The reference has
// no limit for that.
func TestRefreshesFromAnAppsServer(t *testing.T) {
	s, account, _ := limitsServer(t)
	refresh := appSession(t, s, account, newConfidentialClient(t), "one")
	for i := range 200 {
		if w := refresh("198.51.100.1"); w.Code != http.StatusOK {
			t.Fatalf("refresh %d in a minute: %d %s", i+1, w.Code, w.Body.String())
		}
	}
}

// postOauth sends form to an OAuth endpoint from ip.
func postOauth(t *testing.T, s *Server, path, ip string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("DPoP", newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+path, nil))
	r.RemoteAddr = ip + ":1234"
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w
}

// Whoever names ever new clients makes the server fetch ever new documents, on each of the
// endpoints. That stays limited for each address, and nobody else pays for it.
func TestFetchesOfClientDocumentsAreLimited(t *testing.T) {
	s, account, wait := limitsServer(t)
	fetched, asked := 0, 0
	origin := serveClientDocs(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched++
		http.NotFound(w, r)
	}))
	paths := []string{"/oauth/token", "/oauth/revoke", "/oauth/par"}
	form := func() url.Values {
		asked++
		f, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
		f.Set("client_id", fmt.Sprintf("%s/%d.json", origin, asked))
		f.Set("grant_type", "refresh_token")
		f.Set("refresh_token", "nope")
		f.Set("token", "nope")
		return f
	}
	app := newConfidentialClient(t)
	known := appSession(t, s, account, app, "known")
	if w := known("198.51.100.1"); w.Code != http.StatusOK { // fetches the app's
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	for i := range clientFetchLimit.limit - 1 {
		path := paths[i%len(paths)]
		w := postOauth(t, s, path, "198.51.100.1", form())
		if w.Code == http.StatusTooManyRequests || fetched != i+1 {
			t.Fatalf("request %d, to %s: %d documents were fetched, %d %s", i+1, path, fetched, w.Code, w.Body.String())
		}
	}
	if fetched != clientFetchLimit.limit-1 {
		t.Fatalf("%d documents were fetched, want %d", fetched, clientFetchLimit.limit-1)
	}
	for _, path := range []string{"/oauth/token", "/oauth/par"} {
		wantLimited(t, path, postOauth(t, s, path, "198.51.100.1", form()))
	}
	// An unknown token is as good as revoked, whoever the client is.
	if w := postOauth(t, s, "/oauth/revoke", "198.51.100.1", form()); w.Code != http.StatusOK {
		t.Errorf("revoking an unknown token: %d %s", w.Code, w.Body.String())
	}
	if fetched != clientFetchLimit.limit-1 {
		t.Errorf("a refused request fetched a document")
	}
	// What needs no fetch goes on, for the same address: an app that is known, and one
	// on its user's device.
	if w := known("198.51.100.1"); w.Code != http.StatusOK {
		t.Errorf("an app that is known: %d %s", w.Code, w.Body.String())
	}
	if w := appSession(t, s, account, nil, "device")("198.51.100.1"); w.Code != http.StatusOK {
		t.Errorf("an app without a document: %d %s", w.Code, w.Body.String())
	}
	if w := postOauth(t, s, "/oauth/token", "198.51.100.2", form()); w.Code == http.StatusTooManyRequests {
		t.Error("another address is limited too")
	}
	wait(time.Minute)
	if w := postOauth(t, s, "/oauth/token", "198.51.100.1", form()); w.Code == http.StatusTooManyRequests {
		t.Error("still limited a minute later")
	}
}

// Someone who names ever new clients doesn't push out the document of an app that is in
// use here, so its refreshes don't fetch it again.
func TestAppsInUseStayKnown(t *testing.T) {
	setLimit(t, &clientFetchLimit, 1_000_000)
	s, account, _ := limitsServer(t)
	fetched := map[string]int{}
	attachOauthProviderWith(t, s, func(a *provider.Args) {
		a.ClientManagerArgs.Cli = &http.Client{Transport: handleUpdateRoundTripper(func(r *http.Request) (*http.Response, error) {
			fetched[r.URL.Host]++
			if strings.HasSuffix(r.URL.Host, ".apps.dev") {
				doc := `{"client_id":"` + r.URL.String() + `","redirect_uris":["https://` + r.URL.Host + `/cb"],"response_types":["code"],"grant_types":["authorization_code","refresh_token"],"scope":"atproto","dpop_bound_access_tokens":true,"application_type":"web","token_endpoint_auth_method":"none"}`
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(doc))}, nil
			}
			return clientDocsHTTP.Transport.RoundTrip(r)
		})}
	})
	cc := newConfidentialClient(t)
	refresh := appSession(t, s, account, cc, "app")
	if w := refresh("198.51.100.1"); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	// Neither does another account with apps of its own.
	bob := s.createTestAccount(t, "bob.pds.test")
	const own = 20
	for i := range own {
		name := fmt.Sprint("bob", i)
		if w := appSession(t, s, bob, &confidentialClient{id: "https://" + name + ".apps.dev/m.json"}, name)("198.51.100.8"); w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
	for i := range 1200 { // more than two caches hold
		if w := postOauth(t, s, "/oauth/token", "198.51.100.9", url.Values{"client_id": {fmt.Sprintf("https://n%d.apps.dev/m.json", i)}, "grant_type": {"refresh_token"}, "refresh_token": {"nope"}}); w.Code != http.StatusBadRequest {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
	if w := refresh("198.51.100.1"); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	host := strings.Split(cc.id, "/")[2]
	if fetched[host] != 1 || len(fetched) != 1201+own {
		t.Errorf("the app's document was fetched %d times, of %d", fetched[host], len(fetched))
	}
}

// An app that can't be asked for its key because of the limit isn't told that a session
// has ended which hasn't. Signing out of one without a key needs no document.
func TestRevocationOverTheFetchLimit(t *testing.T) {
	setLimit(t, &clientFetchLimit, 0)
	s, account, _ := limitsServer(t)
	cc := newConfidentialClient(t)
	appSession(t, s, account, cc, "app")
	revoke := func(id, name string) *httptest.ResponseRecorder {
		form := url.Values{"client_id": {id}, "token": {"refresh-" + name}}
		if id == cc.id {
			form.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
			form.Set("client_assertion", cc.assertion(t, nil))
		}
		r := authorizationCodeRequest(t, s, form)
		r.URL.Path, r.RequestURI = "/oauth/revoke", "/oauth/revoke"
		r.Header.Del("DPoP")
		r.RemoteAddr = "198.51.100.1:1234"
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w
	}
	sessions := func(name string) (n int64) {
		if err := s.db.Raw(t.Context(), "SELECT count(*) FROM oauth_tokens WHERE refresh_token = ?", nil, "refresh-"+name).Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	wantLimited(t, "an app with a key", revoke(cc.id, "app"))
	if sessions("app") != 1 {
		t.Error("the session has ended")
	}
	const public = "https://public.apps.dev/m.json"
	appSession(t, s, account, &confidentialClient{id: public}, "public")
	if w := revoke(public, "public"); w.Code != http.StatusOK || sessions("public") != 0 {
		t.Errorf("an app without a key: %d %s, %d sessions left", w.Code, w.Body.String(), sessions("public"))
	}
	clientFetchLimit.limit = 1
	if w := revoke(cc.id, "app"); w.Code != http.StatusOK || sessions("app") != 0 {
		t.Errorf("later: %d %s, %d sessions left", w.Code, w.Body.String(), sessions("app"))
	}
}

// openPage opens the page of a pushed request from ip, in the browser with these cookies.
func openPage(s *Server, uri, clientID, ip string, browser []*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+url.Values{"request_uri": {uri}, "client_id": {clientID}}.Encode(), nil)
	for _, c := range browser {
		r.AddCookie(c)
	}
	r.RemoteAddr = ip + ":1234"
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w
}

// Opening its page gives a request more time, any number of times. So how many old ones an
// address can keep that way has a limit. A sign-in that takes no longer than most, with its
// pages, doesn't count.
func TestKeepingOldAuthorizationRequestsIsLimited(t *testing.T) {
	setLimit(t, &parRenewalLimit, 3)
	s, _, _ := manageServer(t)
	attachOauthProvider(t, s)
	now := time.Now()
	s.limitClock = func() time.Time { return now }
	push := func(ip string) (uri string) {
		t.Helper()
		w := parFrom(t, s, ip, nil, nil)
		var out OauthParResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusCreated {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		return out.RequestURI
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if err := s.db.Exec(t.Context(), query, nil, args...).Error; err != nil {
			t.Fatal(err)
		}
	}
	id := func(uri string) string {
		id, err := oauth.DecodeRequestUri(uri)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	expires := func(uri string) (at time.Time) {
		t.Helper()
		if err := s.db.Raw(t.Context(), "SELECT expires_at FROM oauth_authorization_requests WHERE request_id = ?", nil, id(uri)).Scan(&at).Error; err != nil || at.IsZero() {
			t.Fatalf("%v %v", at, err)
		}
		return at
	}
	const client, ip = "http://localhost", "198.51.100.1"
	open := func(uri, ip string, browser []*http.Cookie) *httptest.ResponseRecorder {
		return openPage(s, uri, client, ip, browser)
	}

	young := push(ip)
	browser := open(young, ip, nil).Result().Cookies()
	for range 10 {
		if w := open(young, ip, browser); w.Code != http.StatusSeeOther {
			t.Fatalf("a young request: %d %s", w.Code, w.Body.String())
		}
	}

	old := push(ip)
	exec("UPDATE oauth_authorization_requests SET created_at = ? WHERE request_id = ?", time.Now().Add(-renewedFreely-time.Second), id(old))
	browser = nil
	renew := func(ip string) *httptest.ResponseRecorder {
		w := open(old, ip, browser)
		if browser == nil {
			browser = w.Result().Cookies()
		}
		return w
	}
	for i := range 3 {
		// What isn't renewed doesn't count either: an unknown one, and one of another browser.
		if w := open("urn:ietf:params:oauth:request_uri:req-00000000000000000000000000000000", ip, nil); w.Code != http.StatusBadRequest {
			t.Fatalf("an unknown request: %d %s", w.Code, w.Body.String())
		}
		if w := renew(ip); w.Code != http.StatusSeeOther {
			t.Fatalf("opened %d times: %d %s", i+1, w.Code, w.Body.String())
		}
	}
	soon := time.Now().Add(time.Minute).Truncate(time.Second)
	exec("UPDATE oauth_authorization_requests SET expires_at = ? WHERE request_id = ?", soon, id(old))
	if w := renew(ip); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "60" || !strings.Contains(w.Header().Get("Content-Type"), "text/html") {
		t.Errorf("once more: %d %q %.300s", w.Code, w.Header(), w.Body.String())
	}
	if at := expires(old); !at.Equal(soon) {
		t.Errorf("a refused one was renewed until %v, want %v", at, soon)
	}
	young = push(ip)
	if w := open(young, ip, nil); w.Code != http.StatusSeeOther {
		t.Errorf("a young one after that: %d %s", w.Code, w.Body.String())
	}
	if w := renew("198.51.100.2"); w.Code != http.StatusSeeOther || !expires(old).After(soon) {
		t.Errorf("from another address: %d %s", w.Code, w.Body.String())
	}
	now = now.Add(4 * time.Minute)
	if w := renew(ip); w.Code != http.StatusTooManyRequests {
		t.Errorf("four minutes later: %d %s", w.Code, w.Body.String())
	}
	now = now.Add(time.Minute)
	if w := renew(ip); w.Code != http.StatusSeeOther {
		t.Errorf("five minutes later: %d %s", w.Code, w.Body.String())
	}
}
