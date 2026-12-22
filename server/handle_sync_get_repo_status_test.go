package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSyncRepoNotFound(t *testing.T) {
	s, a := endpointTestServer(t)

	for _, tc := range []struct {
		nsid  string
		did   string
		code  int
		error string
	}{
		{"com.atproto.sync.getRepoStatus", a.Did, http.StatusOK, ""},
		{"com.atproto.sync.getRepoStatus", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", http.StatusBadRequest, "RepoNotFound"},
		{"com.atproto.sync.getRepo", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", http.StatusBadRequest, "RepoNotFound"},
		{"com.atproto.sync.getLatestCommit", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", http.StatusBadRequest, "RepoNotFound"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/xrpc/"+tc.nsid+"?did="+tc.did, nil)
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)

		var res map[string]any
		json.Unmarshal(w.Body.Bytes(), &res)
		if w.Code != tc.code || (tc.error != "" && res["error"] != tc.error) {
			t.Errorf("%s %s: got %d %v, want %d %s", tc.nsid, tc.did, w.Code, res, tc.code, tc.error)
		}
	}
}

// TestGetRepoStatusRevOnlyWhenActive checks that rev is reported for an
// active repo and left out for a deactivated or taken-down one, as the
// reference's getRepoStatus does.
func TestGetRepoStatusRevOnlyWhenActive(t *testing.T) {
	s, a := endpointTestServer(t)
	if err := s.db.Exec(t.Context(), "UPDATE repos SET rev = ? WHERE did = ?", nil, "3laaaaaaaaaaa", a.Did).Error; err != nil {
		t.Fatal(err)
	}
	status := func() map[string]any {
		t.Helper()
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepoStatus?did="+a.Did, "", nil)
		var res map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil {
			t.Fatalf("getRepoStatus: %d %s", w.Code, w.Body.String())
		}
		return res
	}
	if res := status(); res["active"] != true || res["rev"] != "3laaaaaaaaaaa" {
		t.Fatalf("active: %v", res)
	}
	for _, update := range []string{
		"UPDATE repos SET deactivated = true WHERE did = ?",
		"UPDATE repos SET deactivated = false, takedown_ref = 'ref' WHERE did = ?",
	} {
		if err := s.db.Exec(t.Context(), update, nil, a.Did).Error; err != nil {
			t.Fatal(err)
		}
		res := status()
		if _, ok := res["rev"]; ok || res["active"] != false || res["status"] == nil {
			t.Fatalf("%s: %v", update, res)
		}
	}
}
