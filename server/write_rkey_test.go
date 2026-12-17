package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An invalid record key is the client's mistake on every write endpoint: the
// reference refuses it in input validation, with 400 InvalidRequest. Keys the
// MST accepts but the record-key syntax does not (".", "..", over 512
// characters) used to get through to the commit and fail there, as a 500.
func TestWritesRefuseInvalidRecordKeys(t *testing.T) {
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	repo := mustRepoActor(t, s, acct.Did)
	sess, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	record := map[string]any{"$type": "app.bsky.feed.post", "text": "hi"}
	for _, rkey := range []string{".", "..", strings.Repeat("x", 513), "a/b", "has space"} {
		single := map[string]any{"repo": acct.Did, "collection": "app.bsky.feed.post", "rkey": rkey}
		withRecord := map[string]any{"repo": acct.Did, "collection": "app.bsky.feed.post", "rkey": rkey, "record": record}
		batch := func(action string, value any) map[string]any {
			return map[string]any{"repo": acct.Did, "writes": []any{map[string]any{
				"$type": "com.atproto.repo.applyWrites#" + action, "collection": "app.bsky.feed.post", "rkey": rkey, "value": value,
			}}}
		}
		for _, tc := range []struct {
			name, nsid string
			body       any
		}{
			{"createRecord", "createRecord", withRecord},
			{"putRecord", "putRecord", withRecord},
			{"deleteRecord", "deleteRecord", single},
			{"applyWrites create", "applyWrites", batch("create", record)},
			{"applyWrites update", "applyWrites", batch("update", record)},
			{"applyWrites delete", "applyWrites", batch("delete", nil)},
		} {
			body, _ := json.Marshal(tc.body)
			rec := httptest.NewRecorder()
			r, _ := http.NewRequest("POST", "/xrpc/com.atproto.repo."+tc.nsid, strings.NewReader(string(body)))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer "+sess.AccessToken)
			s.echo.ServeHTTP(rec, r)
			var out struct{ Error string }
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			if rec.Code != 400 || out.Error != "InvalidRequest" {
				t.Errorf("%s with key %.20q: %d %s, want 400 InvalidRequest", tc.name, rkey, rec.Code, strings.TrimSpace(rec.Body.String()))
			}
		}
	}
}
