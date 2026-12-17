package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
)

// A write whose account is deleted after the request was authenticated, but
// before it gets the repo's write lock, is refused as the reference refuses
// it (actor-store.ts openDb), and not with a 500.
func TestWriteAfterAccountDeletion(t *testing.T) {
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	repo := mustRepoActor(t, s, acct.Did) // what authentication loaded
	if err := s.db.Client().Exec("DELETE FROM repos WHERE did = ?", acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	record := `"collection":"app.bsky.feed.post","rkey":"k","validate":false,"record":{"$type":"app.bsky.feed.post","text":"hi"}`
	for _, tc := range []struct {
		name, body string
		handler    echo.HandlerFunc
	}{
		{"createRecord", record, s.handleCreateRecord},
		{"putRecord", record, s.handlePutRecord},
		{"deleteRecord", `"collection":"app.bsky.feed.post","rkey":"k"`, s.handleDeleteRecord},
		{"applyWrites", `"writes":[{"$type":"com.atproto.repo.applyWrites#delete","collection":"app.bsky.feed.post","rkey":"k"}]`, s.handleApplyWrites},
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(`{"repo":"`+acct.Did+`",`+tc.body+`}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		c := s.echo.NewContext(r, w)
		c.Set("repo", repo)
		c.Set("credentialKind", credentialLegacyAccess)
		if err := tc.handler(c); err != nil {
			s.echo.HTTPErrorHandler(err, c)
		}
		var out struct{ Error, Message string }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if w.Code != 400 || out.Error != "NotFound" || out.Message != "Repo not found" {
			t.Errorf("%s: %d %s, want 400 NotFound", tc.name, w.Code, strings.TrimSpace(w.Body.String()))
		}
	}
}
