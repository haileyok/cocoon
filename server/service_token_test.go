package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
)

func signServiceToken(t *testing.T, acct *testAccount, aud, lxm string) string {
	t.Helper()
	return mintServiceAuthToken(t, acct.SigningKey, acct.Did, aud, lxm, time.Now().Add(time.Minute))
}

// seedProxyTarget lets a request name did:web:elsewhere.test#svc as its proxy
// without a network lookup; the document has no such service, so anything let
// through fails at the proxy rather than reaching anywhere.
func seedProxyTarget(t *testing.T, s *Server) map[string]string {
	t.Helper()
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc("did:web:elsewhere.test", &identity.DidDoc{Id: "did:web:elsewhere.test"}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	return map[string]string{"atproto-proxy": "did:web:elsewhere.test#svc"}
}

func TestServiceTokenMethodIsTheRoutedMethod(t *testing.T) {
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	headers := seedProxyTarget(t, s)
	token := signServiceToken(t, acct, s.config.Did, "app.bsky.feed.getTimeline")
	headers["Authorization"] = "Bearer " + token

	// The query string used to supply the "method" the lxm was compared with,
	// letting a token for one method reach any other, chat included.
	if _, _, err := s.initializeGenesisRepo(context.Background(), acct.Did, acct.SigningKey); err != nil {
		t.Fatal(err)
	}
	post := `{"repo":"` + acct.Did + `","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"hi","createdAt":"2026-01-01T00:00:00Z"}}`
	for target, want := range map[string]string{
		"/xrpc/chat.bsky.convo.sendMessage?x=/app.bsky.feed.getTimeline":   "InvalidToken",
		"/xrpc/com.atproto.repo.createRecord?x=/app.bsky.feed.getTimeline": "InvalidToken",
		"/xrpc/app.bsky.feed%2EgetTimeline":                                "InvalidRequest",
	} {
		w := serve(s, http.MethodPost, target, post, headers)
		if w.Code != 400 || errorName(w) != want {
			t.Errorf("%s: %d %s, want 400 %s", target, w.Code, w.Body.String(), want)
		}
	}

	// A token still works for the method it names, query string or not.
	blob := signServiceToken(t, acct, s.config.Did, "com.atproto.repo.uploadBlob")
	for _, target := range []string{"/xrpc/com.atproto.repo.uploadBlob", "/xrpc/com.atproto.repo.uploadBlob?x=1"} {
		w := serve(s, http.MethodPost, target, "hello", map[string]string{"Authorization": "Bearer " + blob, "Content-Type": "text/plain"})
		if w.Code != 200 {
			t.Errorf("%s: %d %s, want 200", target, w.Code, w.Body.String())
		}
	}
}

func TestServiceAuthLxmMustBeAMethod(t *testing.T) {
	s, acct := endpointTestServer(t)
	repo, err := s.getRepoActorByDid(context.Background(), acct.Did)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := s.createSession(context.Background(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	mint := func(lxm string) *httptest.ResponseRecorder {
		q := url.Values{"aud": {"did:web:elsewhere.test"}, "lxm": {lxm}}
		return serve(s, http.MethodGet, "/xrpc/com.atproto.server.getServiceAuth?"+q.Encode(), "", map[string]string{"Authorization": "Bearer " + sess.AccessToken})
	}
	for _, lxm := range []string{
		"not a method",
		// The audit's chain: a token "for" a URL that mints a chat token.
		"com.atproto.server.getServiceAuth?aud=did:web:chat.test&lxm=chat.bsky.convo.sendMessage",
	} {
		if w := mint(lxm); w.Code != 400 || errorName(w) != "InvalidRequest" {
			t.Errorf("minting %q: %d %s, want 400 InvalidRequest", lxm, w.Code, w.Body.String())
		}
	}
	if w := mint("app.bsky.feed.getTimeline"); w.Code != 200 {
		t.Errorf("minting an ordinary method: %d %s, want 200", w.Code, w.Body.String())
	}
}

func TestProtectedMethodsNeedASession(t *testing.T) {
	s, acct := endpointTestServer(t)
	headers := seedProxyTarget(t, s)
	repo, err := s.getRepoActorByDid(context.Background(), acct.Did)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := s.createSession(context.Background(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	session := map[string]string{"Authorization": "Bearer " + sess.AccessToken}

	mint := func(aud, lxm string) (int, string) {
		q := url.Values{"aud": {aud}, "lxm": {lxm}}
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.server.getServiceAuth?"+q.Encode(), "", session)
		return w.Code, errorName(w)
	}
	for _, lxm := range []string{
		"com.atproto.identity.signPlcOperation",
		"com.atproto.server.updateEmail",
		"COM.ATPROTO.server.createAppPassword", // matched case-insensitively
	} {
		if code, name := mint("did:web:elsewhere.test", lxm); code != 400 || name != "InvalidRequest" {
			t.Errorf("minting %q: %d %s, want 400 InvalidRequest", lxm, code, name)
		}
	}
	if code, _ := mint("did:web:elsewhere.test", "app.bsky.feed.getTimeline"); code != 200 {
		t.Errorf("minting an ordinary method: %d, want 200", code)
	}

	// A service token addressed here isn't accepted for one either.
	w := serve(s, http.MethodGet, "/xrpc/com.atproto.server.getSession", "", map[string]string{
		"Authorization": "Bearer " + signServiceToken(t, acct, s.config.Did, "com.atproto.server.getSession"),
	})
	if w.Code != 400 || errorName(w) != "InvalidToken" {
		t.Errorf("getSession with a service token: %d %s, want 400 InvalidToken", w.Code, w.Body.String())
	}

	// And the proxy forwards none of them. (Without a session the request
	// is already refused before the proxy, with 401.)
	for _, target := range []string{
		"/xrpc/com.atproto.server.createAppPassword",
		"/xrpc/com.atproto.server.listAppPasswords",
		"/xrpc/com.atproto.admin.sendEmail",
		"/xrpc/com.atproto.server.LISTAPPPASSWORDS",
	} {
		h := map[string]string{"atproto-proxy": headers["atproto-proxy"], "Authorization": session["Authorization"]}
		w := serve(s, http.MethodPost, target, "{}", h)
		if w.Code != 400 || errorName(w) != "InvalidToken" {
			t.Errorf("proxying %s: %d %s, want 400 InvalidToken", target, w.Code, w.Body.String())
		}
	}
}

// An OAuth grant that may call createRecord but holds no repo: scope can
// mint a service token for that method addressed to this PDS. The token must
// not stand in for a session there: as in the reference PDS, a service token
// is taken only by uploadBlob (and createAccount), so it can't write records
// the grant itself can't.
func TestServiceTokenCannotBypassOAuthRepoScope(t *testing.T) {
	const scope = "atproto rpc:com.atproto.repo.createRecord?aud=*"
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)

	target := "/xrpc/com.atproto.server.getServiceAuth?" + url.Values{"aud": {testDid}, "lxm": {"com.atproto.repo.createRecord"}}.Encode()
	r := httptest.NewRequest(http.MethodGet, target, nil)
	setProxyTestOAuth(t, s, r, acct.Did, scope)
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	var minted struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &minted); err != nil || w.Code != http.StatusOK || minted.Token == "" {
		t.Fatalf("getServiceAuth: %d %s", w.Code, w.Body.String())
	}

	body, _ := json.Marshal(map[string]any{"repo": acct.Did, "collection": "app.bsky.feed.post", "rkey": "minted", "record": postRecord("written without repo scope")})
	r = httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.repo.createRecord", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+minted.Token)
	w = httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "InvalidToken") {
		t.Fatalf("createRecord with a minted service token: %d %s, want 400 InvalidToken", w.Code, w.Body.String())
	}
	if _, ok := walkMstLeaves(t, s, acct.Did)["app.bsky.feed.post/minted"]; ok {
		t.Fatal("the service token wrote a record")
	}
}
