package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
	"github.com/labstack/echo/v4"
	"github.com/multiformats/go-multihash"
	"gorm.io/gorm"
)

func insertTestRecord(t *testing.T, s *Server, did, nsid, rkey string, value map[string]any) string {
	t.Helper()
	cbor, err := lexdata.EncodeCBOR(value)
	if err != nil {
		t.Fatalf("marshal cbor: %v", err)
	}
	c, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(cbor)
	if err != nil {
		t.Fatalf("build cid: %v", err)
	}
	rec := models.Record{
		Did:       did,
		CreatedAt: "2024-01-01T00:00:00Z",
		Nsid:      nsid,
		Rkey:      rkey,
		Cid:       c.String(),
		Value:     cbor,
	}
	if err := s.db.Create(context.Background(), &rec, nil).Error; err != nil {
		t.Fatalf("insert record: %v", err)
	}
	return c.String()
}

// TestHandleRepoGetRecordFound returns the locally stored record.
func TestHandleRepoGetRecordFound(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")

	const nsid = "app.bsky.feed.post"
	const rkey = "3laaaaaaaaa2x"
	cidStr := insertTestRecord(t, s, acct.Did, nsid, rkey, map[string]any{
		"$type": nsid,
		"text":  "hello world",
	})

	e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.repo.getRecord?repo="+acct.Did+"&collection="+nsid+"&rkey="+rkey, "", nil)
	if err := s.handleRepoGetRecord(e); err != nil {
		t.Fatalf("handleRepoGetRecord: %v", err)
	}
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v; raw=%s", err, rec.Body.String())
	}
	if got, want := body["uri"], "at://"+acct.Did+"/"+nsid+"/"+rkey; got != want {
		t.Fatalf("uri = %v, want %s", got, want)
	}
	if got := body["cid"]; got != cidStr {
		t.Fatalf("cid = %v, want %s", got, cidStr)
	}
}

// TestHandleRepoGetRecordNotFound returns 400 RecordNotFound for a missing
// record instead of proxying upstream (which would return another record).
func TestHandleRepoGetRecordNotFound(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")

	const nsid = "app.bsky.feed.post"
	insertTestRecord(t, s, acct.Did, nsid, "3laaaaaaaaa2x", map[string]any{
		"$type": nsid,
		"text":  "hello world",
	})

	// s.passport / proxy collaborators are nil; if the handler fell through to
	// handleProxy it would not return a clean 400 RecordNotFound.
	e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.repo.getRecord?repo="+acct.Did+"&collection="+nsid+"&rkey=doesnotexist", "", nil)
	if err := s.handleRepoGetRecord(e); err != nil {
		t.Fatalf("handleRepoGetRecord: %v", err)
	}
	if rec.Code != 400 {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}

	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v; raw=%s", err, rec.Body.String())
	}
	if body["error"] != "RecordNotFound" {
		t.Fatalf("error = %q, want RecordNotFound; body=%s", body["error"], rec.Body.String())
	}
	// Bluesky's social-app substring-matches this phrase to detect a missing
	// (e.g. detached-quote) record, so the message must carry the at-uri.
	wantURI := "at://" + acct.Did + "/" + nsid + "/doesnotexist"
	if msg := body["message"]; !strings.Contains(msg, "Could not locate record: "+wantURI) {
		t.Fatalf("message = %q, want it to contain %q; body=%s", msg, "Could not locate record: "+wantURI, rec.Body.String())
	}
}

// TestRepoReadsResolveHandles checks that getRecord and describeRepo take a
// handle in repo, as the lexicon's at-identifier allows and the reference's
// getDidForActor and assertRepoAvailability resolve, and that a handle no
// account holds (or no repo at all) names nobody.
func TestRepoReadsResolveHandles(t *testing.T) {
	s, acct := endpointTestServer(t)
	other := s.createTestAccount(t, "other.pds.test")
	const nsid = "app.bsky.feed.post"
	insertTestRecord(t, s, other.Did, nsid, "one", map[string]any{"$type": nsid, "text": "other's"})
	cidStr := insertTestRecord(t, s, acct.Did, nsid, "one", map[string]any{"$type": nsid, "text": "hello"})

	for _, repo := range []string{acct.Did, acct.Handle, strings.ToUpper(acct.Handle)} {
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.getRecord?repo="+repo+"&collection="+nsid+"&rkey=one", "", nil)
		var got ComAtprotoRepoGetRecordResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Uri != "at://"+acct.Did+"/"+nsid+"/one" || got.Cid != cidStr {
			t.Fatalf("getRecord repo=%s: %d %s", repo, w.Code, w.Body.String())
		}
	}
	// An empty repo is a missing one, which the lexicon refuses.
	for repo, want := range map[string]string{"nobody.pds.test": "RecordNotFound", "": "InvalidRequest"} {
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.getRecord?repo="+repo+"&collection="+nsid+"&rkey=one", "", nil)
		if w.Code != 400 || errorName(w) != want {
			t.Fatalf("getRecord repo=%q: %d %s", repo, w.Code, w.Body.String())
		}
	}

	for repo, want := range map[string]string{"nobody.pds.test": "RepoNotFound", "": "InvalidRequest"} {
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.describeRepo?repo="+repo, "", nil)
		if w.Code != 400 || errorName(w) != want {
			t.Fatalf("describeRepo repo=%q: %d %s", repo, w.Code, w.Body.String())
		}
	}
}

// TestRepoReadsRejectNonASCIIHandles checks that a repo parameter which is
// not valid handle syntax is refused before it is lowercased. Go's
// strings.ToLower folds the Kelvin sign (U+212A) to "k", so without the
// syntax check "Kelly.pds.test" would read kelly.pds.test's repo.
func TestRepoReadsRejectNonASCIIHandles(t *testing.T) {
	s, _ := endpointTestServer(t)
	kelly := s.createTestAccount(t, "kelly.pds.test")
	const nsid = "app.bsky.feed.post"
	insertTestRecord(t, s, kelly.Did, nsid, "one", map[string]any{"$type": nsid, "text": "kelly's"})
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc(kelly.Did, &identity.DidDoc{Id: kelly.Did}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)

	kelvin := url.QueryEscape("Kelly.pds.test")
	if strings.ToLower("Kelly.pds.test") != "kelly.pds.test" {
		t.Fatal("test premise: the Kelvin sign no longer lowercases to k")
	}
	for _, target := range []string{
		"/xrpc/com.atproto.repo.getRecord?repo=" + kelvin + "&collection=" + nsid + "&rkey=one",
		"/xrpc/com.atproto.repo.describeRepo?repo=" + kelvin,
		"/xrpc/com.atproto.repo.listRecords?repo=" + kelvin + "&collection=" + nsid,
	} {
		w := serve(s, http.MethodGet, target, "", nil)
		if w.Code != 400 || errorName(w) != "InvalidRequest" {
			t.Fatalf("%s: %d %s", target, w.Code, w.Body.String())
		}
	}
	// The ASCII handle, in any case, still reads it.
	w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.getRecord?repo=KELLY.pds.test&collection="+nsid+"&rkey=one", "", nil)
	if w.Code != 200 {
		t.Fatalf("ascii handle: %d %s", w.Code, w.Body.String())
	}
}

// TestGetActorByHandleEmpty checks that an empty handle names no one: gorm's
// First drops a zero-valued condition and would return the first actor.
func TestGetActorByHandleEmpty(t *testing.T) {
	s := newTestServer(t)
	s.createTestAccount(t, "first.pds.test")
	if a, err := s.getActorByHandle(t.Context(), ""); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("empty handle: %+v, %v", a, err)
	}
}

// TestRepoReadsUseMiddlewareResolution checks that the handlers serve the
// account the read middleware resolved and checked, not a second lookup of
// the handle. A handle moved between the two lookups (here, between the
// middleware and the handler) to a deactivated account must not expose it.
func TestRepoReadsUseMiddlewareResolution(t *testing.T) {
	const nsid = "app.bsky.feed.post"
	for _, tc := range []struct {
		name    string
		target  string
		handler func(*Server) echo.HandlerFunc
		check   func(t *testing.T, body []byte, want string)
	}{
		{"getRecord", "/xrpc/com.atproto.repo.getRecord?repo=swap.pds.test&collection=" + nsid + "&rkey=one",
			func(s *Server) echo.HandlerFunc { return s.handleRepoGetRecord },
			func(t *testing.T, body []byte, want string) {
				var got ComAtprotoRepoGetRecordResponse
				if json.Unmarshal(body, &got) != nil || got.Uri != "at://"+want+"/"+nsid+"/one" {
					t.Fatalf("served %s, want %s", body, want)
				}
			}},
		{"listRecords", "/xrpc/com.atproto.repo.listRecords?repo=swap.pds.test&collection=" + nsid,
			func(s *Server) echo.HandlerFunc { return s.handleListRecords },
			func(t *testing.T, body []byte, want string) {
				var got ComAtprotoRepoListRecordsResponse
				if json.Unmarshal(body, &got) != nil || len(got.Records) != 1 || got.Records[0].Uri != "at://"+want+"/"+nsid+"/one" {
					t.Fatalf("served %s, want %s", body, want)
				}
			}},
		{"describeRepo", "/xrpc/com.atproto.repo.describeRepo?repo=swap.pds.test",
			func(s *Server) echo.HandlerFunc { return s.handleDescribeRepo },
			func(t *testing.T, body []byte, want string) {
				var got ComAtprotoRepoDescribeRepoResponse
				if json.Unmarshal(body, &got) != nil || got.Did != want {
					t.Fatalf("served %s, want %s", body, want)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			active := s.createTestAccount(t, "swap.pds.test")
			hidden := s.createTestAccount(t, "hidden.pds.test")
			insertTestRecord(t, s, active.Did, nsid, "one", map[string]any{"$type": nsid, "text": "public"})
			insertTestRecord(t, s, hidden.Did, nsid, "one", map[string]any{"$type": nsid, "text": "hidden"})
			if err := s.db.Exec(t.Context(), "UPDATE repos SET deactivated = true WHERE did = ?", nil, hidden.Did).Error; err != nil {
				t.Fatal(err)
			}
			cache := identity.NewMemCache(10)
			for _, did := range []string{active.Did, hidden.Did} {
				if err := cache.PutDoc(did, &identity.DidDoc{Id: did}); err != nil {
					t.Fatal(err)
				}
			}
			s.passport = identity.NewPassport(nil, cache)

			// Between the middleware's check and the handler, the handle
			// moves from the active account to the deactivated one.
			swap := func(e echo.Context) error {
				for _, q := range []struct{ handle, did string }{
					{"moved.pds.test", active.Did}, {"swap.pds.test", hidden.Did},
				} {
					if err := s.db.Exec(t.Context(), "UPDATE actors SET handle = ? WHERE did = ?", nil, q.handle, q.did).Error; err != nil {
						t.Fatal(err)
					}
				}
				return tc.handler(s)(e)
			}
			e, rec := newRequestContext(http.MethodGet, tc.target, "", nil)
			if err := s.handleRepoReadMiddleware(swap)(e); err != nil {
				t.Fatal(err)
			}
			if rec.Code != 200 {
				t.Fatalf("%d %s", rec.Code, rec.Body.String())
			}
			tc.check(t, rec.Body.Bytes(), active.Did)
		})
	}
}
