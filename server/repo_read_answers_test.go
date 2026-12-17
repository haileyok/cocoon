package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/identity"
)

// TestRepoReadRefusals compares what every read says about an account it won't
// serve with what the reference says (assertRepoAvailability in
// api/com/atproto/sync/util.ts and the handlers that call it).
func TestRepoReadRefusals(t *testing.T) {
	const cid = "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454"
	const unknown = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	type answer struct{ name, message string }
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		ask := func(t *testing.T, target string, want answer) {
			t.Helper()
			w := serve(s, http.MethodGet, "/xrpc/com.atproto."+target, "", nil)
			var got struct{ Error, Message string }
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatalf("%s: %d %.200s", target, w.Code, w.Body)
			}
			if w.Code != http.StatusBadRequest || (answer{got.Error, got.Message}) != want {
				t.Errorf("%s: %d %q %q, want 400 %q %q", target, w.Code, got.Error, got.Message, want.name, want.message)
			}
		}
		set := func(column string, value any) {
			t.Helper()
			if err := s.db.Client().Table("repos").Where("did = ?", acct.Did).Update(column, value).Error; err != nil {
				t.Fatal(err)
			}
		}
		reads := func(did string) []string {
			return []string{
				"sync.getRepo?did=" + did,
				"sync.getCheckout?did=" + did,
				"sync.getHead?did=" + did,
				"sync.getBlocks?did=" + did + "&cids=" + cid,
				"sync.getRecord?did=" + did + "&collection=com.example.note&rkey=one",
				"sync.getLatestCommit?did=" + did,
				"sync.listBlobs?did=" + did,
				"sync.getBlob?did=" + did + "&cid=" + cid,
				"repo.describeRepo?repo=" + did,
			}
		}
		for _, state := range []struct {
			name, did string
			enter     func()
			want      answer
		}{
			{"unknown", unknown, func() {}, answer{"RepoNotFound", "Could not find repo for DID: " + unknown}},
			{"deactivated", acct.Did, func() { set("deactivated", true) }, answer{"RepoDeactivated", "Repo has been deactivated: " + acct.Did}},
			// A takedown outranks a deactivation.
			{"takendown", acct.Did, func() { set("takedown_ref", "mod/1") }, answer{"RepoTakendown", "Repo has been takendown: " + acct.Did}},
		} {
			state.enter()
			for _, target := range reads(state.did) {
				ask(t, target, state.want)
			}
			ask(t, "repo.listRecords?collection=com.example.note&repo="+state.did, answer{"InvalidRequest", "Could not find repo: " + state.did})
			ask(t, "repo.getRecord?collection=com.example.note&rkey=one&repo="+state.did, answer{"InvalidRequest", "Could not locate record"})
		}
		// The status is for anyone to see.
		ask(t, "sync.getRepoStatus?did="+unknown, answer{"RepoNotFound", "Could not find repo for DID: " + unknown})
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepoStatus?did="+acct.Did, "", nil)
		if got := strings.TrimSpace(w.Body.String()); w.Code != 200 || got != `{"did":"`+acct.Did+`","active":false,"status":"takendown"}` {
			t.Errorf("getRepoStatus: %d %s", w.Code, got)
		}

		// An active account without a commit.
		set("takedown_ref", nil)
		set("deactivated", false)
		set("root", nil)
		set("rev", "")
		ask(t, "sync.getRepo?did="+acct.Did, answer{"InvalidRequest", "Could not find repo for DID: " + acct.Did})
		ask(t, "sync.getCheckout?did="+acct.Did, answer{"InvalidRequest", "Could not find repo for DID: " + acct.Did})
		ask(t, "sync.getHead?did="+acct.Did, answer{"HeadNotFound", "Could not find root for DID: " + acct.Did})
		ask(t, "sync.getLatestCommit?did="+acct.Did, answer{"RepoNotFound", "Could not find root for DID: " + acct.Did})
		ask(t, "sync.getRecord?collection=com.example.note&rkey=one&did="+acct.Did, answer{"InvalidRequest", "Could not find repo for DID: " + acct.Did})
		w = serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepoStatus?did="+acct.Did, "", nil)
		if got := strings.TrimSpace(w.Body.String()); w.Code != 200 || got != `{"did":"`+acct.Did+`","active":true}` {
			t.Errorf("getRepoStatus without a commit: %d %s", w.Code, got)
		}
	})
}

// What a taken-down account may read with a session made with allowTakendown is
// what the reference gives AuthScope.Takendown: the three sync methods that
// export its own repo. It opens nobody else's.
func TestReadsOfTakendownSession(t *testing.T) {
	const cid = "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454"
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		down := s.createTestAccount(t, "down.pds.test")
		if _, _, err := s.initializeGenesisRepo(t.Context(), down.Did, down.SigningKey); err != nil {
			t.Fatal(err)
		}
		otherDown := s.createTestAccount(t, "otherdown.pds.test")
		mustExec(t, s, "UPDATE repos SET takedown_ref = 'mod/1' WHERE did IN (?, ?)", down.Did, otherDown.Did)
		var restricted ComAtprotoServerCreateSessionResponse
		if w := signIn(s, down, true); json.Unmarshal(w.Body.Bytes(), &restricted) != nil || w.Code != 200 {
			t.Fatalf("allowTakendown sign-in: %d %s", w.Code, w.Body)
		}

		cache := identity.NewMemCache(1)
		if err := cache.PutDoc(acct.Did, &identity.DidDoc{Id: acct.Did}); err != nil { // for describeRepo
			t.Fatal(err)
		}
		s.passport = identity.NewPassport(nil, cache)

		const scope, hidden, blob = "InvalidToken", "RepoTakendown", "BlobNotFound"
		for _, tc := range []struct {
			method, query          string
			own, otherDown, active string // "" is a 200
		}{
			{"sync.getRepo", "did=%s", "", hidden, ""},
			{"sync.listBlobs", "did=%s", "", hidden, ""},
			{"sync.getBlob", "cid=" + cid + "&did=%s", blob, hidden, blob},
			{"sync.getLatestCommit", "did=%s", scope, scope, scope},
			{"sync.getRecord", "collection=com.example.note&rkey=one&did=%s", scope, scope, scope},
			{"sync.getBlocks", "cids=" + cid + "&did=%s", scope, scope, scope},
			{"sync.getHead", "did=%s", scope, scope, scope},
			{"sync.getCheckout", "did=%s", scope, scope, scope},
			// These ignore the token, so they show what anyone sees.
			{"repo.describeRepo", "repo=%s", hidden, hidden, ""},
			{"repo.listRecords", "collection=com.example.note&repo=%s", "InvalidRequest", "InvalidRequest", ""},
		} {
			ask := func(whose, did, want string) {
				t.Helper()
				w := serve(s, http.MethodGet, "/xrpc/com.atproto."+tc.method+"?"+strings.ReplaceAll(tc.query, "%s", did), "", map[string]string{"Authorization": "Bearer " + restricted.AccessJwt})
				if (w.Code == 200) != (want == "") || (want != "" && errorName(w) != want) {
					t.Errorf("%s, %s: %d %.200s, want %q", tc.method, whose, w.Code, w.Body, want)
				}
			}
			ask("the taken-down account's own", down.Did, tc.own)
			ask("another taken-down account's", otherDown.Did, tc.otherDown)
			ask("an active account's", acct.Did, tc.active)
		}
	})
}

// Credentials sent with a sync read have to be good, even for a repo anyone
// may read, and caches have to know that the answer depends on them. The repo
// methods ignore credentials.
func TestSyncReadCredentials(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		session, err := s.createSession(t.Context(), &mustRepoActor(t, s, acct.Did).Repo)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			authorization string
			status        int
			name          string
		}{
			{"", 200, ""},
			{"Bearer " + session.AccessToken, 200, ""},
			{"bearer " + session.AccessToken, 200, ""},
			{"Basic YWRtaW46YWRtaW4tdGVzdC1wYXNzd29yZA==", 200, ""},
			{"Basic YWRtaW46d3Jvbmc=", 401, "AuthenticationRequired"},
			{"Bearer " + session.RefreshToken, 400, "InvalidToken"},
			{"Bearer nonsense", 400, "InvalidToken"},
			{"Digest nonsense", 400, "InvalidToken"},
			{"Bearer", 400, "InvalidToken"},
			{"Bearer a b", 400, "InvalidToken"},
		} {
			header := map[string]string{}
			if tc.authorization != "" {
				header["Authorization"] = tc.authorization
			}
			w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getLatestCommit?did="+acct.Did, "", header)
			if w.Code != tc.status || errorName(w) != tc.name {
				t.Errorf("%.20q: %d %s, want %d %q", tc.authorization, w.Code, w.Body, tc.status, tc.name)
			}
			if cc, vary := w.Header().Get("Cache-Control"), w.Header().Values("Vary"); cc != "private" || !strings.Contains(strings.Join(vary, ","), "Authorization") {
				t.Errorf("%.20q: Cache-Control %q, Vary %q", tc.authorization, cc, vary)
			}
			if w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.listRecords?collection=com.example.note&repo="+acct.Did, "", header); w.Code != 200 {
				t.Errorf("listRecords with %.20q: %d %s", tc.authorization, w.Code, w.Body)
			}
		}
	})
}
