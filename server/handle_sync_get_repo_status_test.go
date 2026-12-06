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
