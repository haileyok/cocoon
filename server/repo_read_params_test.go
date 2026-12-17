package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/identity"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

// TestRepoReadChecksTheRepoServed asks for a taken-down repo in every way a
// query can name it. A parameter can be given twice, once empty, and whoever
// takes the first value then sees another repo than whoever takes the first
// that is not empty. The check and the handler must not differ in that.
func TestRepoReadChecksTheRepoServed(t *testing.T) {
	s := newTestServer(t)
	s.echo = echo.New()
	s.echo.Validator = newTestValidator()
	s.echo.Pre(middleware.RemoveTrailingSlash()) // as New does
	s.addRoutes()
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	account := s.createTestAccount(t, "alice.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	const collection, rkey = "com.example.note", "one"
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc(account.Did, &identity.DidDoc{Id: account.Did, AlsoKnownAs: []string{"at://alice.test"}}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	head, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	const payload = "a public blob"
	blobCID, rec := blobRecord(t, payload)
	rec["$type"] = collection
	uploadTestBlob(t, s, account, payload)
	rk := rkey
	if _, err := s.repoman.applyWrites(t.Context(), head.Repo, []Op{{Type: OpTypeCreate, Collection: collection, Rkey: &rk, Record: &rec}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if head, err = s.getRepoActorByDid(t.Context(), account.Did); err != nil {
		t.Fatal(err)
	}
	root, err := repoRootCID(head.Root)
	if err != nil {
		t.Fatal(err)
	}

	get := func(method, query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/xrpc/"+method+"?"+query, nil)
		rec := httptest.NewRecorder()
		s.echo.ServeHTTP(rec, req)
		return rec
	}
	record := "&collection=" + collection + "&rkey=" + rkey
	const takendown = "RepoTakendown"
	routes := []struct{ method, param, rest, refusal string }{
		{"com.atproto.repo.describeRepo", "repo", "", takendown},
		{"com.atproto.repo.listRecords", "repo", "&collection=" + collection, "Could not find repo"},
		{"com.atproto.repo.getRecord", "repo", record, "Could not locate record"},
		{"com.atproto.sync.getRecord", "did", record, takendown},
		{"com.atproto.sync.getBlocks", "did", "&cids=" + root.String(), takendown},
		{"com.atproto.sync.getLatestCommit", "did", "", takendown},
		{"com.atproto.sync.getRepo", "did", "", takendown},
		{"com.atproto.sync.getCheckout", "did", "", takendown},
		{"com.atproto.sync.getHead", "did", "", takendown},
		{"com.atproto.sync.listBlobs", "did", "", takendown},
		{"com.atproto.sync.getBlob", "did", "&cid=" + blobCID.String(), takendown},
	}

	// The requests are good ones: they work while the account is active.
	for _, r := range routes {
		if rec := get(r.method, r.param+"="+url.QueryEscape(account.Did)+r.rest); rec.Code != 200 {
			t.Errorf("%s of an active account: %d %s", r.method, rec.Code, rec.Body)
		}
	}
	takeDown(t, s, account.Did)

	for _, r := range routes {
		idents := []string{account.Did}
		if r.param == "repo" {
			idents = append(idents, "alice.test")
		}
		for _, ident := range idents {
			p, v := r.param, url.QueryEscape(ident)
			named := p + "=" + v
			if rec := get(r.method, named+r.rest); rec.Code != 400 || !strings.Contains(rec.Body.String(), r.refusal) {
				t.Errorf("%s?%s: %d %.200s, want %s", r.method, named, rec.Code, rec.Body, r.refusal)
			}
			for _, q := range []string{
				p + "=&" + named, p + "&" + named, named + "&" + p + "=", "=x&" + named, "&&" + named,
				p + "=%zz&" + named, p + "=;&" + named, p + "=%00&" + named, "%" + hexByte(p[0]) + p[1:] + "=" + v,
				p + "=&%" + hexByte(p[0]) + p[1:] + "=" + v, named + "&" + named, p + "=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa&" + named,
				named + ";", p + "=+&" + named, strings.ToUpper(p) + "=" + v, p + "[]=" + v + "&" + p + "=&" + named,
			} {
				if rec := get(r.method, q+r.rest); rec.Code < 400 || rec.Code >= 500 {
					t.Errorf("%s?%s: %d, want a refusal", r.method, q, rec.Code)
				}
				if rec := get(r.method, strings.TrimPrefix(r.rest, "&")+"&"+q); rec.Code < 400 || rec.Code >= 500 {
					t.Errorf("%s?%s&%s: %d, want a refusal", r.method, r.rest, q, rec.Code)
				}
			}
		}
	}
}

func hexByte(b byte) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{digits[b>>4], digits[b&15]})
}
