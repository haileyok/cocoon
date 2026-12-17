package server

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

// The repo read gate vets the repo named in the query string. A JSON body on
// the same GET must not be able to name a different (taken-down) repo.
func TestGetHandlersIgnoreBodyParams(t *testing.T) {
	s, victim := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	_, record := blobRecord(t, "hidden")
	root, blocks, _ := importFixture(t, victim.Did, []string{"app.bsky.feed.post/secret"}, record)
	if code, msg := callImportRepo(t, s, victim, bytes.NewReader(importCAR(t, []cid.Cid{root}, blocks))); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}
	other := s.createTestAccount(t, "active.pds.test")
	ref := "takedown-1"
	if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", victim.Did).Update("takedown_ref", &ref).Error; err != nil {
		t.Fatal(err)
	}

	// Control: naming the taken-down repo in the query is refused.
	if w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.listRecords?repo="+victim.Did+"&collection=app.bsky.feed.post", "", nil); w.Code != 400 || !strings.Contains(w.Body.String(), "Could not find repo") {
		t.Fatalf("control: %d %s", w.Code, w.Body.String())
	}

	for name, tc := range map[string]struct{ target, body string }{
		"listRecords, other repo in query": {"/xrpc/com.atproto.repo.listRecords?repo=" + other.Did + "&collection=app.bsky.feed.post", `{"repo":"` + victim.Did + `"}`},
		"listRecords, body only":           {"/xrpc/com.atproto.repo.listRecords?collection=app.bsky.feed.post", `{"repo":"` + victim.Did + `"}`},
		"getBlocks, body only":             {"/xrpc/com.atproto.sync.getBlocks?cids=" + root.String(), `{"did":"` + victim.Did + `"}`},
	} {
		t.Run(name, func(t *testing.T) {
			w := serve(s, http.MethodGet, tc.target, tc.body, nil)
			if strings.Contains(w.Body.String(), victim.Did) || (w.Code == 200 && strings.HasPrefix(tc.target, "/xrpc/com.atproto.sync.getBlocks")) {
				t.Fatalf("taken-down repo served via the body: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestGetBlocksBoundsResponses(t *testing.T) {
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	root, blocks, _ := importFixture(t, acct.Did, []string{"app.bsky.feed.post/big"}, postRecord(strings.Repeat("A", 100<<10)))
	if code, msg := callImportRepo(t, s, acct, bytes.NewReader(importCAR(t, []cid.Cid{root}, blocks))); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}
	var big cid.Cid
	for _, b := range blocks {
		if len(b.RawData()) > 50<<10 {
			big = b.Cid()
		}
	}
	if !big.Defined() {
		t.Fatal("no large block")
	}
	get := func(cids ...string) *httptest.ResponseRecorder {
		return serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getBlocks?did="+acct.Did+"&cids="+strings.Join(cids, "&cids="), "", nil)
	}

	one := get(big.String())
	if one.Code != 200 {
		t.Fatalf("control: %d %s", one.Code, one.Body.String())
	}
	repeated := make([]string, 200)
	for i := range repeated {
		repeated[i] = big.String()
	}
	if w := get(repeated...); w.Code != 200 || w.Body.Len() != one.Body.Len() {
		t.Fatalf("duplicates not collapsed: %d, %d bytes vs %d", w.Code, w.Body.Len(), one.Body.Len())
	}

	many := make([]string, getBlocksMaxCids+1)
	for i := range many {
		h, _ := multihash.Sum([]byte(fmt.Sprint(i)), multihash.SHA2_256, -1)
		many[i] = cid.NewCidV1(cid.DagCBOR, h).String()
	}
	if w := get(many...); w.Code != 400 {
		t.Fatalf("%d cids: %d, want 400", len(many), w.Code)
	}
	if w := get(big.String(), many[0]); w.Code != 400 || !strings.Contains(w.Body.String(), many[0]) {
		t.Fatalf("missing cid: %d %s, want 400 naming it", w.Code, w.Body.String())
	}
}

// countingBody records how much of a request body a handler read.
type countingBody struct {
	r    *strings.Reader
	read int
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.read += n
	return n, err
}
func (b *countingBody) Close() error { return nil }

func TestRequestBodyLimit(t *testing.T) {
	s, _ := endpointTestServer(t)
	post := func(path string, size int, chunked bool) (*httptest.ResponseRecorder, *countingBody) {
		body := &countingBody{r: strings.NewReader(`{"identifier":"` + strings.Repeat("a", size) + `","password":"x"}`)}
		r := httptest.NewRequest(http.MethodPost, path, nil)
		r.Body = body
		r.ContentLength = int64(body.r.Len())
		if chunked {
			r.ContentLength = -1
		}
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w, body
	}

	// Control: an ordinary sign-in body reaches the handler.
	if w, _ := post("/xrpc/com.atproto.server.createSession", 10, false); w.Code == http.StatusRequestEntityTooLarge {
		t.Fatalf("small body refused: %d", w.Code)
	}
	w, body := post("/xrpc/com.atproto.server.createSession", 8<<20, false)
	if w.Code != http.StatusRequestEntityTooLarge || errorName(w) != "PayloadTooLargeError" || body.read != 0 {
		t.Fatalf("declared 8 MiB body: %d %s, read %d bytes", w.Code, w.Body.String(), body.read)
	}
	w, body = post("/xrpc/com.atproto.server.createSession", 8<<20, true)
	if w.Code != http.StatusRequestEntityTooLarge || body.read > defaultBodyLimit+64<<10 {
		t.Fatalf("chunked 8 MiB body: %d, read %d bytes", w.Code, body.read)
	}
	if w, _ := post("/xrpc/com.atproto.server.createSession", 10, true); w.Code == http.StatusRequestEntityTooLarge {
		t.Fatal("small chunked body refused")
	}
	// Who is asking comes first, as in the reference, and nothing is read from
	// someone who may not.
	for _, chunked := range []bool{false, true} {
		w, body = post("/xrpc/com.atproto.repo.createRecord", 8<<20, chunked)
		if w.Code != http.StatusUnauthorized || body.read != 0 {
			t.Fatalf("8 MiB body without a session (chunked %v): %d %s, read %d bytes", chunked, w.Code, w.Body.String(), body.read)
		}
	}

	// Routes with their own limits, and the proxy, are not cut to 150 KiB.
	// These requests carry no credentials, so they stop at authentication.
	for _, path := range []string{
		"/xrpc/com.atproto.repo.uploadBlob",
		"/xrpc/com.atproto.repo.importRepo",
		"/xrpc/com.atproto.space.importRepo",
		"/xrpc/app.bsky.unknown.procedure",
	} {
		if w, _ := post(path, 2<<20, false); w.Code == http.StatusRequestEntityTooLarge {
			t.Fatalf("%s: 2 MiB body refused by the global limit", path)
		}
	}
	if w, _ := post("/xrpc/com.atproto.space.createRecord", 500<<10, false); w.Code == http.StatusRequestEntityTooLarge {
		t.Fatal("space.createRecord: 500 KiB body refused under its 1 MB limit")
	}
	if w, _ := post("/xrpc/com.atproto.space.createRecord", 2<<20, false); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("space.createRecord: 2 MiB body got %d, want 413", w.Code)
	}
}

// Methods whose limits the reference PDS raises accept bodies above 150 KiB
// from a signed-in account.
func TestRaisedBodyLimitsAcceptLargeWrites(t *testing.T) {
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	if _, _, err := s.initializeGenesisRepo(context.Background(), acct.Did, acct.SigningKey); err != nil {
		t.Fatal(err)
	}
	sess, err := s.createSession(context.Background(), &mustRepoActor(t, s, acct.Did).Repo)
	if err != nil {
		t.Fatal(err)
	}
	auth := map[string]string{"Authorization": "Bearer " + sess.AccessToken}
	text := strings.Repeat("a", 200<<10)
	record := `{"$type":"app.bsky.feed.post","text":"` + text + `","createdAt":"2026-01-01T00:00:00Z"}`

	for name, tc := range map[string]struct{ path, body string }{
		"createRecord":   {"/xrpc/com.atproto.repo.createRecord", `{"repo":"` + acct.Did + `","collection":"app.bsky.feed.post","rkey":"big1","validate":false,"record":` + record + `}`},
		"putRecord":      {"/xrpc/com.atproto.repo.putRecord", `{"repo":"` + acct.Did + `","collection":"app.bsky.feed.post","rkey":"big2","validate":false,"record":` + record + `}`},
		"applyWrites":    {"/xrpc/com.atproto.repo.applyWrites", `{"repo":"` + acct.Did + `","validate":false,"writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","rkey":"big3","value":` + record + `}]}`},
		"putPreferences": {"/xrpc/app.bsky.actor.putPreferences", `{"preferences":[{"$type":"app.bsky.actor.defs#savedFeedsPrefV2","items":[],"note":"` + text + `"}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			if w := serve(s, http.MethodPost, tc.path, tc.body, auth); w.Code != 200 {
				t.Fatalf("%d KiB body: %d %.200s", len(tc.body)>>10, w.Code, w.Body.String())
			}
		})
	}

	big := `{"preferences":[{"$type":"app.bsky.actor.defs#savedFeedsPrefV2","items":[],"note":"` + strings.Repeat("a", 400<<10) + `"}]}`
	if w := serve(s, http.MethodPost, "/xrpc/app.bsky.actor.putPreferences", big, auth); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("400 KiB preferences: %d, want 413", w.Code)
	}
}
