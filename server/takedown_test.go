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

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/oauth/provider"
	acomatproto "github.com/jcalabro/atmos/api/comatproto"
)

// takedownTestServer is a routed server whose firehose events can be read.
func takedownTestServer(t *testing.T) (*Server, *testAccount, <-chan *firehose.Event) {
	t.Helper()
	s, acct := endpointTestServer(t)
	persister, err := NewDbPersister(s.db.Client(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.evtpersister = persister
	s.evtman = firehose.NewEventManager(persister)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	evts, _, err := s.evtman.Subscribe(ctx, "takedown-test", func(*firehose.Event) bool { return true }, nil)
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

func nextAccountEvent(t *testing.T, evts <-chan *firehose.Event, did string) *acomatproto.SyncSubscribeRepos_Account {
	t.Helper()
	timeout := time.After(2 * time.Second)
	for {
		select {
		case ev := <-evts:
			if ev.RepoAccount != nil && ev.RepoAccount.DID == did {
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
	if ev.Active || !ev.Status.HasVal() || ev.Status.Val() != "takendown" {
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
	if ev.Active || !ev.Status.HasVal() || ev.Status.Val() != "deactivated" {
		t.Fatalf("reversal while deactivated: active=%v status=%v", ev.Active, ev.Status)
	}
	setTakedown(t, s, acct.Did, true, "")
	nextAccountEvent(t, evts, acct.Did)
	if code, res := adminCall(t, s, http.MethodPost, "/xrpc/com.atproto.admin.updateSubjectStatus",
		`{"subject":{"$type":"com.atproto.admin.defs#repoRef","did":"`+acct.Did+`"},"deactivated":{"applied":false}}`); code != 200 {
		t.Fatalf("reactivate: %d %s", code, res)
	}
	ev = nextAccountEvent(t, evts, acct.Did)
	if ev.Active || !ev.Status.HasVal() || ev.Status.Val() != "takendown" {
		t.Fatalf("reactivating a taken-down account announced active=%v status=%v", ev.Active, ev.Status)
	}

	// One request can't take an account down and reactivate it.
	if code, _ := adminCall(t, s, http.MethodPost, "/xrpc/com.atproto.admin.updateSubjectStatus",
		`{"subject":{"$type":"com.atproto.admin.defs#repoRef","did":"`+acct.Did+`"},"takedown":{"applied":true},"deactivated":{"applied":false}}`); code != 400 {
		t.Fatalf("takedown+activate: %d, want 400", code)
	}

	setTakedown(t, s, acct.Did, false, "")
	ev = nextAccountEvent(t, evts, acct.Did)
	if !ev.Active || ev.Status.HasVal() {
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

// A taken-down account's restricted session reaches what the reference PDS
// opens to its com.atproto.takendown scope (enough to leave: export the repo,
// mint a createAccount token, deactivate) and nothing else.
func TestTakendownSessionCanLeave(t *testing.T) {
	s, acct, evts := takedownTestServer(t)
	ctx := context.Background()
	if _, _, err := s.initializeGenesisRepo(ctx, acct.Did, acct.SigningKey); err != nil {
		t.Fatal(err)
	}
	other := s.createTestAccount(t, "other.pds.test")
	if _, _, err := s.initializeGenesisRepo(ctx, other.Did, other.SigningKey); err != nil {
		t.Fatal(err)
	}
	setTakedown(t, s, other.Did, true, "")
	setTakedown(t, s, acct.Did, true, "")
	nextAccountEvent(t, evts, acct.Did)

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

	// What it needs to leave.
	if w := mint("did:web:new-pds.test", "com.atproto.server.createAccount"); w.Code != 200 {
		t.Fatalf("migration token: %d %s", w.Code, w.Body.String())
	}
	if w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, "", auth); w.Code != 200 {
		t.Fatalf("exporting its own repo: %d %s", w.Code, w.Body.String())
	}
	if w := serve(s, http.MethodGet, "/xrpc/app.bsky.actor.getPreferences", "", auth); w.Code != 200 {
		t.Fatalf("getPreferences: %d %s", w.Code, w.Body.String())
	}

	// Still hidden from everyone else, and the session reaches no one else's.
	if w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, "", nil); errorName(w) != "RepoTakendown" {
		t.Fatalf("anonymous export: %d %s", w.Code, w.Body.String())
	}
	if w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+other.Did, "", auth); errorName(w) != "RepoTakendown" {
		t.Fatalf("another taken-down repo: %d %s", w.Code, w.Body.String())
	}

	// Nothing else.
	if w := mint("did:web:api.bsky.test", "app.bsky.feed.getTimeline"); w.Code != 400 || errorName(w) != "InvalidToken" {
		t.Fatalf("other service token: %d %s, want 400 InvalidToken", w.Code, w.Body.String())
	}
	for _, target := range []string{
		"/xrpc/com.atproto.server.getSession",
		"/xrpc/com.atproto.repo.listMissingBlobs",
		"/xrpc/com.atproto.sync.getLatestCommit?did=" + acct.Did,
		"/xrpc/app.bsky.feed.getTimeline",
	} {
		if w := serve(s, http.MethodGet, target, "", auth); w.Code == 200 {
			t.Fatalf("%s accepted the restricted session: %s", target, w.Body.String())
		}
	}
	body := `{"repo":"` + acct.Did + `","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"x","createdAt":"2026-01-01T00:00:00Z"}}`
	if w := serve(s, http.MethodPost, "/xrpc/com.atproto.repo.createRecord", body, auth); w.Code == 200 {
		t.Fatalf("createRecord accepted the restricted session: %s", w.Body.String())
	}
	w = serve(s, http.MethodPost, "/xrpc/com.atproto.server.refreshSession", "", map[string]string{"Authorization": "Bearer " + sess.RefreshJwt})
	if w.Code != 401 || errorName(w) != "AccountTakedown" {
		t.Fatalf("refresh: %d %s, want 401 AccountTakedown", w.Code, w.Body.String())
	}

	// Deactivating keeps the takedown in what it announces.
	if w := serve(s, http.MethodPost, "/xrpc/com.atproto.server.deactivateAccount", "{}", auth); w.Code != 200 {
		t.Fatalf("deactivateAccount: %d %s", w.Code, w.Body.String())
	}
	if ev := nextAccountEvent(t, evts, acct.Did); ev.Active || !ev.Status.HasVal() || ev.Status.Val() != "takendown" {
		t.Fatalf("deactivation while taken down announced active=%v status=%v", ev.Active, ev.Status)
	}

	// Lifting the takedown restores ordinary sign-in.
	setTakedown(t, s, acct.Did, false, "")
	if w := signIn(s, acct, false); w.Code != 200 {
		t.Fatalf("sign-in after reversal: %d %s", w.Code, w.Body.String())
	}
}

func TestTakedownRefusesBrowserSignin(t *testing.T) {
	s, _, _ := manageServer(t)
	s.evtman = s.newTestEvtman(t)
	acct := s.createTestAccount(t, "takendown.pds.test")
	signin := func(a *testAccount) string {
		w := browserDo(s, nil, "POST", "/account/signin", url.Values{"username": {a.Handle}, "password": {a.Password}})
		if w.Code != 303 {
			t.Fatalf("sign-in: %d", w.Code)
		}
		return w.Header().Get("Location")
	}
	control := s.createTestAccount(t, "control.pds.test")
	if loc := signin(control); strings.HasPrefix(loc, "/account/signin") {
		t.Fatalf("control sign-in went back to %q", loc)
	}
	setTakedown(t, s, acct.Did, true, "")
	if loc := signin(acct); !strings.HasPrefix(loc, "/account/signin") {
		t.Fatalf("taken-down account signed in, redirected to %q", loc)
	}
}

func TestUpdateSubjectStatusRequiresApplied(t *testing.T) {
	s, acct, _ := takedownTestServer(t)
	for _, body := range []string{`"takedown":{}`, `"deactivated":{}`} {
		code, res := adminCall(t, s, http.MethodPost, "/xrpc/com.atproto.admin.updateSubjectStatus",
			`{"subject":{"$type":"com.atproto.admin.defs#repoRef","did":"`+acct.Did+`"},`+body+`}`)
		if code != 400 {
			t.Fatalf("%s: %d %s, want 400", body, code, res)
		}
	}
}

// The restricted session is matched on the route echo picked, so an encoded
// method name can't slip into the service proxy, and through the proxy only
// reports and ozone inbox methods are open, as in the reference PDS.
func TestTakendownSessionRouteMatching(t *testing.T) {
	s, acct, _ := takedownTestServer(t)
	setTakedown(t, s, acct.Did, true, "")
	w := signIn(s, acct, true)
	var sess ComAtprotoServerCreateSessionResponse
	if err := json.Unmarshal(w.Body.Bytes(), &sess); err != nil || sess.AccessJwt == "" {
		t.Fatalf("allowTakendown sign-in: %d %s", w.Code, w.Body.String())
	}
	// Proxied calls name a DID whose cached document has no such service, so
	// a call let through fails at the proxy without any network lookup.
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc("did:web:elsewhere.test", &identity.DidDoc{Id: "did:web:elsewhere.test"}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	answer := func(method, target string) (int, string, string) {
		r := httptest.NewRequest(method, target, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+sess.AccessJwt)
		r.Header.Set("atproto-proxy", "did:web:elsewhere.test#svc")
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		var out struct{ Error, Message string }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out.Error, out.Message
	}
	refused := func(method, target string) bool {
		code, name, message := answer(method, target)
		return code == 400 && name == "InvalidToken" && message == "Bad token scope"
	}

	for _, tc := range []struct{ method, path string }{
		{"POST", "/xrpc/com.atproto.identity.requestPlcOperationSignature"},
		{"POST", "/xrpc/com.atproto.identity.signPlcOperation"},
		{"POST", "/xrpc/com.atproto.server.deactivateAccount"},
		{"GET", "/xrpc/com.atproto.sync.getBlob?did=" + acct.Did + "&cid=bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"},
		{"GET", "/xrpc/com.atproto.sync.listBlobs?did=" + acct.Did},
		{"POST", "/xrpc/com.atproto.moderation.createReport"},
		{"GET", "/xrpc/tools.ozone.inbox.listThreads"},
	} {
		if refused(tc.method, tc.path) {
			t.Errorf("%s %s: refused, want it open to the restricted session", tc.method, tc.path)
		}
	}
	// Encoded names of open methods name nothing, as in the reference.
	for _, tc := range []struct{ method, path string }{
		{"POST", "/xrpc/com.atproto.identity%2EsignPlcOperation"},
		{"GET", "/xrpc/com.atproto.server%2EgetServiceAuth?aud=did:web:x.test&lxm=com.atproto.server.createAccount"},
		{"GET", "/xrpc/tools.ozone.inbox%2ElistThreads"},
	} {
		if code, _, message := answer(tc.method, tc.path); code != 400 || message != "invalid xrpc path" {
			t.Errorf("%s %s: %d %s, want it refused", tc.method, tc.path, code, message)
		}
	}
	for _, tc := range []struct{ method, path string }{
		// Other proxied methods.
		{"GET", "/xrpc/app.bsky.feed.getTimeline"},
		{"POST", "/xrpc/tools.ozone.moderation.emitEvent"},
		// Other local methods.
		{"POST", "/xrpc/com.atproto.identity.submitPlcOperation"},
		{"POST", "/xrpc/com.atproto.server.activateAccount"},
		{"GET", "/xrpc/com.atproto.sync.getLatestCommit?did=" + acct.Did},
	} {
		if !refused(tc.method, tc.path) {
			t.Errorf("%s %s: let through, want it refused", tc.method, tc.path)
		}
	}
}
