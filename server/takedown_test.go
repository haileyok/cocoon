package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/events"
	"github.com/haileyok/cocoon/oauth/provider"
)

// takedownTestServer is a routed server whose firehose events can be read.
func takedownTestServer(t *testing.T) (*Server, *testAccount, <-chan *events.XRPCStreamEvent) {
	t.Helper()
	s, acct := endpointTestServer(t)
	persister, err := NewDbPersister(s.db.Client(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.evtman = events.NewEventManager(persister)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	evts, _, err := s.evtman.Subscribe(ctx, "takedown-test", func(*events.XRPCStreamEvent) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, acct, evts
}

func setTakedown(t *testing.T, s *Server, did string, applied bool, extra string) {
	t.Helper()
	body := `{"subject":{"$type":"com.atproto.admin.defs#repoRef","did":"` + did + `"},"takedown":{"applied":` +
		map[bool]string{true: "true", false: "false"}[applied] + `,"ref":"test"}` + extra + `}`
	if code, res := adminCall(t, s, http.MethodPost, "/xrpc/com.atproto.admin.updateSubjectStatus", body); code != 200 {
		t.Fatalf("updateSubjectStatus: %d %s", code, res)
	}
}

func nextAccountEvent(t *testing.T, evts <-chan *events.XRPCStreamEvent, did string) *atproto.SyncSubscribeRepos_Account {
	t.Helper()
	timeout := time.After(2 * time.Second)
	for {
		select {
		case ev := <-evts:
			if ev.RepoAccount != nil && ev.RepoAccount.Did == did {
				return ev.RepoAccount
			}
		case <-timeout:
			t.Fatal("no #account event")
			return nil
		}
	}
}

func serve(s *Server, method, target, body string, header map[string]string) *httptest.ResponseRecorder {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, target, nil)
	} else {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w
}

func signIn(s *Server, acct *testAccount, allowTakendown bool) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]any{"identifier": acct.Handle, "password": acct.Password, "allowTakendown": allowTakendown})
	return serve(s, http.MethodPost, "/xrpc/com.atproto.server.createSession", string(body), nil)
}

func TestTakedownReportsAndAnnouncesStatus(t *testing.T) {
	s, acct, evts := takedownTestServer(t)

	setTakedown(t, s, acct.Did, true, "")
	ev := nextAccountEvent(t, evts, acct.Did)
	if ev.Active || ev.Status == nil || *ev.Status != "takendown" {
		t.Fatalf("takedown event: active=%v status=%v", ev.Active, ev.Status)
	}
	w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepoStatus?did="+acct.Did, "", nil)
	var st struct {
		Active bool
		Status *string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || st.Active || st.Status == nil || *st.Status != "takendown" {
		t.Fatalf("getRepoStatus: %d %s", w.Code, w.Body.String())
	}

	// Toggling deactivation underneath a takedown keeps reporting it.
	// This request lifts the takedown, then deactivates: one event each.
	setTakedown(t, s, acct.Did, false, `,"deactivated":{"applied":true}`)
	nextAccountEvent(t, evts, acct.Did)
	ev = nextAccountEvent(t, evts, acct.Did)
	if ev.Active || ev.Status == nil || *ev.Status != "deactivated" {
		t.Fatalf("reversal while deactivated: active=%v status=%v", ev.Active, ev.Status)
	}
	setTakedown(t, s, acct.Did, true, "")
	nextAccountEvent(t, evts, acct.Did)
	if code, res := adminCall(t, s, http.MethodPost, "/xrpc/com.atproto.admin.updateSubjectStatus",
		`{"subject":{"$type":"com.atproto.admin.defs#repoRef","did":"`+acct.Did+`"},"deactivated":{"applied":false}}`); code != 200 {
		t.Fatalf("reactivate: %d %s", code, res)
	}
	ev = nextAccountEvent(t, evts, acct.Did)
	if ev.Active || ev.Status == nil || *ev.Status != "takendown" {
		t.Fatalf("reactivating a taken-down account announced active=%v status=%v", ev.Active, ev.Status)
	}

	// One request can't take an account down and reactivate it.
	if code, _ := adminCall(t, s, http.MethodPost, "/xrpc/com.atproto.admin.updateSubjectStatus",
		`{"subject":{"$type":"com.atproto.admin.defs#repoRef","did":"`+acct.Did+`"},"takedown":{"applied":true},"deactivated":{"applied":false}}`); code != 400 {
		t.Fatalf("takedown+activate: %d, want 400", code)
	}

	setTakedown(t, s, acct.Did, false, "")
	ev = nextAccountEvent(t, evts, acct.Did)
	if !ev.Active || ev.Status != nil {
		t.Fatalf("reversal event: active=%v status=%v", ev.Active, ev.Status)
	}
}

func TestTakedownEndsSessionsAndRefusesSignIn(t *testing.T) {
	s, acct, _ := takedownTestServer(t)

	w := signIn(s, acct, false)
	if w.Code != 200 {
		t.Fatalf("control sign-in: %d %s", w.Code, w.Body.String())
	}
	var sess ComAtprotoServerCreateSessionResponse
	if err := json.Unmarshal(w.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	getSession := func(tok string) *httptest.ResponseRecorder {
		return serve(s, http.MethodGet, "/xrpc/com.atproto.server.getSession", "", map[string]string{"Authorization": "Bearer " + tok})
	}
	if w := getSession(sess.AccessJwt); w.Code != 200 {
		t.Fatalf("control getSession: %d %s", w.Code, w.Body.String())
	}
	setProxyTestOAuth(t, s, httptest.NewRequest(http.MethodGet, "/", nil), acct.Did, "atproto")
	countOAuth := func() int64 {
		var n int64
		if err := s.db.Client().Model(&provider.OauthToken{}).Where("sub = ?", acct.Did).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	if countOAuth() == 0 {
		t.Fatal("control: no OAuth session")
	}

	setTakedown(t, s, acct.Did, true, "")

	if w := getSession(sess.AccessJwt); w.Code == 200 {
		t.Fatalf("access token survived the takedown: %s", w.Body.String())
	}
	if n := countOAuth(); n != 0 {
		t.Fatalf("%d OAuth sessions survived the takedown", n)
	}
	w = serve(s, http.MethodPost, "/xrpc/com.atproto.server.refreshSession", "", map[string]string{"Authorization": "Bearer " + sess.RefreshJwt})
	if w.Code == 200 {
		t.Fatalf("refresh token survived the takedown: %s", w.Body.String())
	}
	if w := signIn(s, acct, false); w.Code != 401 || errorName(w) != "AccountTakedown" {
		t.Fatalf("sign-in: %d %s, want 401 AccountTakedown", w.Code, w.Body.String())
	}
}

func TestTakendownSessionCanOnlyMigrate(t *testing.T) {
	s, acct, _ := takedownTestServer(t)
	setTakedown(t, s, acct.Did, true, "")

	w := signIn(s, acct, true)
	if w.Code != 200 {
		t.Fatalf("allowTakendown sign-in: %d %s", w.Code, w.Body.String())
	}
	var sess ComAtprotoServerCreateSessionResponse
	if err := json.Unmarshal(w.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	if sess.Active || sess.Status == nil || *sess.Status != "takendown" {
		t.Fatalf("session status: active=%v status=%v", sess.Active, sess.Status)
	}
	auth := map[string]string{"Authorization": "Bearer " + sess.AccessJwt}
	mint := func(aud, lxm string) *httptest.ResponseRecorder {
		q := url.Values{"aud": {aud}, "lxm": {lxm}}
		return serve(s, http.MethodGet, "/xrpc/com.atproto.server.getServiceAuth?"+q.Encode(), "", auth)
	}

	if w := mint("did:web:new-pds.test", "com.atproto.server.createAccount"); w.Code != 200 {
		t.Fatalf("migration token: %d %s", w.Code, w.Body.String())
	}
	if w := mint("did:web:api.bsky.test", "app.bsky.feed.getTimeline"); w.Code != 400 || errorName(w) != "InvalidToken" {
		t.Fatalf("other service token: %d %s, want 400 InvalidToken", w.Code, w.Body.String())
	}
	for _, target := range []string{
		"/xrpc/com.atproto.server.getSession",
		"/xrpc/app.bsky.actor.getPreferences",
		"/xrpc/com.atproto.repo.listMissingBlobs",
	} {
		if w := serve(s, http.MethodGet, target, "", auth); w.Code == 200 {
			t.Fatalf("%s accepted the restricted session: %s", target, w.Body.String())
		}
	}
	w = serve(s, http.MethodPost, "/xrpc/com.atproto.server.refreshSession", "", map[string]string{"Authorization": "Bearer " + sess.RefreshJwt})
	if w.Code != 401 || errorName(w) != "AccountTakedown" {
		t.Fatalf("refresh: %d %s, want 401 AccountTakedown", w.Code, w.Body.String())
	}

	// Lifting the takedown restores ordinary sign-in.
	setTakedown(t, s, acct.Did, false, "")
	if w := signIn(s, acct, false); w.Code != 200 {
		t.Fatalf("sign-in after reversal: %d %s", w.Code, w.Body.String())
	}
}
