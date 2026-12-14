package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	for _, target := range []string{
		"/xrpc/chat.bsky.convo.sendMessage?x=/app.bsky.feed.getTimeline",
		"/xrpc/com.atproto.repo.createRecord?x=/app.bsky.feed.getTimeline",
		"/xrpc/app.bsky.feed%2EgetTimeline",
	} {
		w := serve(s, http.MethodPost, target, post, headers)
		if w.Code != 400 || errorName(w) != "InvalidRequest" {
			t.Errorf("%s: %d %s, want 400 InvalidRequest", target, w.Code, w.Body.String())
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
