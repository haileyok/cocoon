package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/models"
)

// Clients read other people's records through their own PDS. getRecord used to
// answer RecordNotFound for every repo that isn't here.
func TestGetRecordElsewhere(t *testing.T) {
	const nsid, upstreamAnswer = "app.bsky.feed.post", `{"uri":"at://x","cid":"y","value":{}}`
	s, account, auth, up := newUpstreamServer(t, map[string]map[string]string{
		"did:web:other.test": {"#bsky_appview": "https://203.0.113.11"},
	}, answerJSON(upstreamAnswer))
	s.config.AdminPassword = "test-admin-password"
	insertTestRecord(t, s, account.Did, nsid, "one", map[string]any{"$type": nsid, "text": "here"})
	hidden := s.createTestAccount(t, "hidden.pds.test")
	insertTestRecord(t, s, hidden.Did, nsid, "one", map[string]any{"$type": nsid, "text": "hidden"})
	takenDown := s.createTestAccount(t, "takendown.pds.test")
	insertTestRecord(t, s, takenDown.Did, nsid, "one", map[string]any{"$type": nsid, "text": "taken down"})
	for did, column := range map[string]string{hidden.Did: "deactivated", takenDown.Did: "takedown_ref"} {
		value := any(true)
		if column == "takedown_ref" {
			value = "ref"
		}
		if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", did).Update(column, value).Error; err != nil {
			t.Fatal(err)
		}
	}
	path := func(repo, rkey string) string {
		return "/xrpc/com.atproto.repo.getRecord?" + url.Values{"repo": {repo}, "collection": {nsid}, "rkey": {rkey}}.Encode()
	}
	otherAppView := map[string]string{"atproto-proxy": "did:web:other.test#bsky_appview"}

	for _, tc := range []struct {
		name, path string
		headers    map[string]string
		host       string // of the service asked, or "" for none
		status     int
		want       string // in the body
	}{
		{"here", path(account.Did, "one"), otherAppView, "", 200, `"text":"here"`},
		{"here, by handle", path(account.Handle, "one"), nil, "", 200, `"text":"here"`},
		{"not a record here", path(account.Did, "two"), nil, "", 400, `{"error":"RecordNotFound","message":"Could not locate record: at://` + account.Did + `/app.bsky.feed.post/two"}`},
		{"not a record here, by handle", path(account.Handle, "two"), nil, "", 400, `{"error":"RecordNotFound","message":"Could not locate record: at://` + account.Did + `/app.bsky.feed.post/two"}`},
		{"DID elsewhere", path("did:web:elsewhere.test", "one"), nil, "203.0.113.10", 200, upstreamAnswer},
		{"handle elsewhere", path("elsewhere.test", "one"), nil, "203.0.113.10", 200, upstreamAnswer},
		{"signed in", path("did:web:elsewhere.test", "one"), auth, "203.0.113.10", 200, upstreamAnswer},
		{"another AppView", path("did:web:elsewhere.test", "one"), otherAppView, "203.0.113.11", 200, upstreamAnswer},
		{"deactivated", path(hidden.Did, "one"), nil, "203.0.113.10", 200, upstreamAnswer},
		{"deactivated, by handle", path(hidden.Handle, "one"), nil, "203.0.113.10", 200, upstreamAnswer},
		{"taken down", path(takenDown.Did, "one"), nil, "203.0.113.10", 200, upstreamAnswer},
		{"malformed handle", path("nope", "one"), nil, "", 400, `"InvalidRequest"`},
		{"no repo", path("", "one"), nil, "", 400, `"InvalidRequest"`},
		{"malformed CID", path("did:web:elsewhere.test", "one") + "&cid=nope", nil, "", 400, `{"error":"InvalidRequest","message":"Invalid com.atproto.repo.getRecord params: Invalid CID string (got \"nope\")"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := serve(s, "GET", tc.path, "", tc.headers)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.want) {
				t.Errorf("got %d %s, want %d %s", w.Code, w.Body, tc.status, tc.want)
			}
			calls := up.take()
			if tc.host == "" {
				if len(calls) != 0 {
					t.Errorf("upstream saw %+v", calls)
				}
				return
			}
			_, query, _ := strings.Cut(tc.path, "?")
			if len(calls) != 1 || calls[0].host != tc.host || calls[0].path != "/xrpc/com.atproto.repo.getRecord" || calls[0].query != query {
				t.Fatalf("upstream saw %+v, want one call to %s", calls, tc.host)
			}
			if auth := calls[0].header.Get("Authorization"); auth != "" {
				t.Errorf("sent credentials: %s", auth)
			}
		})
	}

	// The admin still reads a taken-down record from here.
	r, err := http.NewRequestWithContext(context.Background(), "GET", path(takenDown.Did, "one"), nil)
	if err != nil {
		t.Fatal(err)
	}
	r.SetBasicAuth("admin", s.config.AdminPassword)
	w := serve(s, "GET", path(takenDown.Did, "one"), "", map[string]string{"Authorization": r.Header.Get("Authorization")})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "taken down") || len(up.take()) != 0 {
		t.Errorf("admin: %d %s", w.Code, w.Body)
	}
}
