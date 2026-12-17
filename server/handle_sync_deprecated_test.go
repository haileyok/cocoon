package server

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

// getHead and getCheckout are served here. They used to go to the AppView,
// which has neither.
func TestDeprecatedSyncMethods(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("one"), Record: rmPostRecord("1")})
		head := toAtmos(t, currentRoot(t, s, acct.Did)).String()
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getHead?did="+acct.Did, "", nil)
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"root":"`+head+`"}` {
			t.Errorf("getHead: %d %s", w.Code, w.Body)
		}
		w = serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getCheckout?did="+acct.Did, "", nil)
		repo := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, "", nil)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != carType || !bytes.Equal(w.Body.Bytes(), repo.Body.Bytes()) {
			t.Errorf("getCheckout: %d, %d bytes; getRepo: %d bytes", w.Code, w.Body.Len(), repo.Body.Len())
		}
	})
}
