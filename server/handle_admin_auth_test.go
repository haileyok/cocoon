package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminAuth(t *testing.T) {
	s, account := endpointTestServer(t)
	s.config.AdminPassword = "correct"
	// updateSubjectStatus announces the account's status on the firehose.
	s.evtman = s.newTestEvtman(t)

	call := func(method, nsid, body string, auth func(r *http.Request)) (int, string) {
		r := httptest.NewRequest(method, "/xrpc/"+nsid, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = nsid + ":1" // an address may send only so many wrong passwords
		auth(r)
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		var res struct{ Error string }
		json.Unmarshal(w.Body.Bytes(), &res)
		return w.Code, res.Error
	}
	none := func(r *http.Request) {}
	wrong := func(r *http.Request) { r.SetBasicAuth("admin", "wrong") }
	user := func(r *http.Request) { r.SetBasicAuth("alice", "correct") }
	prefix := func(r *http.Request) { r.SetBasicAuth("admin", "correc") }
	longer := func(r *http.Request) { r.SetBasicAuth("admin", "correct!") }
	empty := func(r *http.Request) { r.SetBasicAuth("admin", "") }
	bearer := func(r *http.Request) { r.Header.Set("Authorization", "Bearer not-an-admin") }
	admin := func(r *http.Request) { r.SetBasicAuth("admin", "correct") }

	methods := []struct {
		method, nsid, body string
		moderator          bool
	}{
		{http.MethodPost, "com.atproto.server.createInviteCode", `{"useCount":1}`, false},
		{http.MethodPost, "com.atproto.server.createInviteCodes", `{"codeCount":1,"useCount":1}`, false},
		{http.MethodGet, "com.atproto.admin.getAccountInfo?did=" + account.Did, "", true},
		{http.MethodGet, "com.atproto.admin.getAccountInfos?dids=" + account.Did, "", true},
		{http.MethodGet, "com.atproto.admin.getInviteCodes", "", true},
		{http.MethodPost, "com.atproto.admin.disableInviteCodes", `{}`, true},
		{http.MethodPost, "com.atproto.admin.disableAccountInvites", `{"account":"` + account.Did + `"}`, true},
		{http.MethodPost, "com.atproto.admin.enableAccountInvites", `{"account":"` + account.Did + `"}`, true},
		{http.MethodPost, "com.atproto.admin.sendEmail", `{"recipientDid":"` + account.Did + `","senderDid":"` + account.Did + `","content":"x"}`, true},
		{http.MethodPost, "com.atproto.admin.updateAccountEmail", `{"account":"` + account.Did + `","email":"new@example.com"}`, false},
		{http.MethodPost, "com.atproto.admin.updateAccountPassword", `{"did":"` + account.Did + `","password":"new"}`, false},
		{http.MethodPost, "com.atproto.admin.deleteAccount", `{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}`, false},
		{http.MethodGet, "com.atproto.admin.getSubjectStatus?did=" + account.Did, "", true},
		{http.MethodPost, "com.atproto.admin.updateSubjectStatus", `{"subject":{"$type":"com.atproto.admin.defs#repoRef","did":"` + account.Did + `"},"takedown":{"applied":false}}`, true},
	}
	for _, m := range methods {
		for _, auth := range []func(r *http.Request){none, wrong, user, prefix, longer, empty} {
			if code, name := call(m.method, m.nsid, m.body, auth); code != http.StatusUnauthorized || name != "AuthenticationRequired" {
				t.Fatalf("%s: got %d %s, want 401 AuthenticationRequired", m.nsid, code, name)
			}
		}
		want := "AuthenticationRequired"
		if m.moderator {
			want = "UntrustedIss"
		}
		if code, name := call(m.method, m.nsid, m.body, bearer); code != http.StatusUnauthorized || name != want {
			t.Fatalf("%s with a bearer token: got %d %s, want 401 %s", m.nsid, code, name, want)
		}
		if code, name := call(m.method, m.nsid, m.body, admin); code != http.StatusOK {
			t.Fatalf("%s as admin: got %d %s, want 200", m.nsid, code, name)
		}
	}
}

// With no admin password configured, no credentials are the admin's, not
// even an empty password.
func TestAdminAuthNeedsAConfiguredPassword(t *testing.T) {
	s, _ := endpointTestServer(t)
	s.config.AdminPassword = ""
	r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.createInviteCode", strings.NewReader(`{"useCount":1}`))
	r.Header.Set("Content-Type", "application/json")
	r.SetBasicAuth("admin", "")
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("empty admin password: %d, want 401", w.Code)
	}
}
