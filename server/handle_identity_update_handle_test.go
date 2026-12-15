package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/events"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/models"
)

func TestUpdateHandleRefusesATakenHandle(t *testing.T) {
	s := newTestServer(t)
	p := newPlcTestServer(t)
	s.attachPlcClient(t, p)
	alice := s.createTestAccount(t, "alice."+testHostname)
	bob := s.createTestAccount(t, "bob."+testHostname)

	update := func(handle string) (int, string) {
		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+handle+`"}`, nil)
		repo, err := s.getRepoActorByDid(context.Background(), bob.Did)
		if err != nil {
			t.Fatal(err)
		}
		e.Set("repo", repo)
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Fatal(err)
		}
		return rec.Code, rec.Body.String()
	}

	for _, handle := range []string{alice.Handle, strings.ToUpper(alice.Handle)} {
		code, body := update(handle)
		if code != http.StatusBadRequest || !strings.Contains(body, "HandleNotAvailable") {
			t.Fatalf("%s: got %d %s, want 400 HandleNotAvailable", handle, code, body)
		}
	}
	if len(p.ops) != 0 {
		t.Fatalf("a PLC operation was sent for a taken handle: %d", len(p.ops))
	}
	actor, err := s.getActorByHandle(context.Background(), bob.Handle)
	if err != nil || actor.Did != bob.Did {
		t.Fatalf("bob lost his handle: %v %v", actor, err)
	}

	if _, body := update(bob.Handle); strings.Contains(body, "HandleNotAvailable") {
		t.Fatalf("the account's own handle was refused as taken: %s", body)
	}
}

func TestUpdateHandleAlsoKnownAs(t *testing.T) {
	cases := []struct {
		name      string
		existing  []string
		oldHandle string
		newHandle string
		want      []string
	}{
		{
			name:      "keeps new handle first and preserves extra aliases",
			existing:  []string{"at://alice.pds.test", "https://alice.example.com", "https://ident.link/agent-of/did:plc:abc"},
			oldHandle: "alice.pds.test",
			newHandle: "alice2.pds.test",
			want:      []string{"at://alice2.pds.test", "https://alice.example.com", "https://ident.link/agent-of/did:plc:abc"},
		},
		{
			name:      "heals handle previously appended after extra alias",
			existing:  []string{"https://alice.example.com", "at://alice.pds.test"},
			oldHandle: "alice.pds.test",
			newHandle: "alice2.pds.test",
			want:      []string{"at://alice2.pds.test", "https://alice.example.com"},
		},
		{
			name:      "deduplicates when new handle is already present",
			existing:  []string{"at://alice2.pds.test", "https://alice.example.com"},
			oldHandle: "alice.pds.test",
			newHandle: "alice2.pds.test",
			want:      []string{"at://alice2.pds.test", "https://alice.example.com"},
		},
		{
			name:      "promotes secondary matching handle without duplicating",
			existing:  []string{"at://alice.pds.test", "at://alice2.pds.test", "https://alice.example.com"},
			oldHandle: "alice.pds.test",
			newHandle: "alice2.pds.test",
			want:      []string{"at://alice2.pds.test", "https://alice.example.com"},
		},
		{
			name:      "preserves unrelated secondary at:// alias",
			existing:  []string{"at://alice.pds.test", "at://other.example.com", "https://alice.example.com"},
			oldHandle: "alice.pds.test",
			newHandle: "alice2.pds.test",
			want:      []string{"at://alice2.pds.test", "at://other.example.com", "https://alice.example.com"},
		},
		{
			name:      "replaces first at:// entry when oldHandle drifted from PLC",
			existing:  []string{"at://stale.pds.test", "https://alice.example.com"},
			oldHandle: "alice.pds.test",
			newHandle: "alice2.pds.test",
			want:      []string{"at://alice2.pds.test", "https://alice.example.com"},
		},
		{
			name:      "prepends when no at:// entry exists",
			existing:  []string{"https://alice.example.com"},
			oldHandle: "alice.pds.test",
			newHandle: "alice2.pds.test",
			want:      []string{"at://alice2.pds.test", "https://alice.example.com"},
		},
		{
			name:      "handles empty list",
			existing:  nil,
			oldHandle: "alice.pds.test",
			newHandle: "alice2.pds.test",
			want:      []string{"at://alice2.pds.test"},
		},
		{
			name:      "matches existing handles case-insensitively",
			existing:  []string{"at://Alice.PDS.Test", "https://alice.example.com"},
			oldHandle: "alice.pds.test",
			newHandle: "alice2.pds.test",
			want:      []string{"at://alice2.pds.test", "https://alice.example.com"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := updateHandleAlsoKnownAs(tc.existing, tc.oldHandle, tc.newHandle)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("updateHandleAlsoKnownAs(%v, %q, %q) = %v, want %v", tc.existing, tc.oldHandle, tc.newHandle, got, tc.want)
			}
		})
	}
}

func TestUpdateHandlePreservesAliasOrderBustsCacheAndOrdersDBBeforeEvent(t *testing.T) {
	s := newTestServer(t)
	p := newPlcTestServer(t)
	s.attachPlcClient(t, p)

	cache := identity.NewMemCache(10)
	s.passport = identity.NewPassport(p.srv.Client(), cache, identity.WithPlcURL(p.srv.URL))

	alice := s.createTestAccount(t, "alice."+testHostname)
	const extraAlias = "https://alice.example.com"
	p.log = identity.DidAuditLog{{
		Did: alice.Did,
		Cid: "bafyreioldcid",
		Operation: identity.DidLogEntry{
			Type:        "plc_operation",
			AlsoKnownAs: []string{"at://" + alice.Handle, extraAlias},
			Services: map[string]identity.OperationService{
				"atproto_pds": {Type: "AtprotoPersonalDataServer", Endpoint: "https://" + testHostname},
			},
			VerificationMethods: map[string]string{"atproto": "did:key:zTest"},
			RotationKeys:        []string{"did:key:zRot"},
		},
	}}

	newHandle := "alice2." + testHostname
	if err := cache.PutDoc(alice.Did, &identity.DidDoc{Id: alice.Did, AlsoKnownAs: []string{"at://" + alice.Handle}}); err != nil {
		t.Fatal(err)
	}
	if err := cache.PutDid(alice.Handle, alice.Did); err != nil {
		t.Fatal(err)
	}
	if err := cache.PutDid(newHandle, "did:plc:stale0000000000000000000"); err != nil {
		t.Fatal(err)
	}

	subCtx, cancelSub := context.WithCancel(context.Background())
	defer cancelSub()
	var handleInDBAtEvent string
	evts, cancelEvt, err := s.evtman.Subscribe(subCtx, "update-handle-test", func(e *events.XRPCStreamEvent) bool {
		if e.RepoIdentity != nil {
			if a, err := s.getActorByHandle(context.Background(), newHandle); err == nil {
				handleInDBAtEvent = a.Handle
			}
			return true
		}
		return false
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancelEvt()

	repo, err := s.getRepoActorByDid(context.Background(), alice.Did)
	if err != nil {
		t.Fatal(err)
	}
	e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+newHandle+`"}`, nil)
	e.Set("repo", repo)
	if err := s.handleIdentityUpdateHandle(e); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d %s, want 200", rec.Code, rec.Body.String())
	}

	if len(p.ops) != 1 {
		t.Fatalf("expected 1 PLC op, got %d", len(p.ops))
	}
	wantAka := []string{"at://" + newHandle, extraAlias}
	if !reflect.DeepEqual(p.ops[0].AlsoKnownAs, wantAka) {
		t.Fatalf("PLC alsoKnownAs = %v, want %v", p.ops[0].AlsoKnownAs, wantAka)
	}

	if _, ok := cache.GetDoc(alice.Did); ok {
		t.Fatalf("expected DID doc cache entry to be evicted")
	}
	if _, ok := cache.GetDid(alice.Handle); ok {
		t.Fatalf("expected old handle %q to be evicted from handle cache", alice.Handle)
	}
	if _, ok := cache.GetDid(newHandle); ok {
		t.Fatalf("expected new handle %q stale cache entry to be evicted", newHandle)
	}

	select {
	case evt := <-evts:
		if evt.RepoIdentity.Did != alice.Did || evt.RepoIdentity.Handle == nil || *evt.RepoIdentity.Handle != newHandle {
			t.Fatalf("unexpected identity event: %+v", evt.RepoIdentity)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for RepoIdentity event")
	}
	if handleInDBAtEvent != newHandle {
		t.Fatalf("DB did not have new handle %q when RepoIdentity event was emitted (saw %q)", newHandle, handleInDBAtEvent)
	}

	actor, err := s.getActorByHandle(context.Background(), newHandle)
	if err != nil || actor.Did != alice.Did {
		t.Fatalf("DB handle not updated: %v %v", actor, err)
	}

	// Retry when PLC already has the target alsoKnownAs (e.g. previous DB update failed):
	// should not send a redundant or duplicate PLC operation.
	if err := s.db.Exec(context.Background(), "UPDATE actors SET handle = ? WHERE did = ?", nil, alice.Handle, alice.Did).Error; err != nil {
		t.Fatal(err)
	}
	p.log[0].Operation.AlsoKnownAs = wantAka
	p.ops = nil

	repo, err = s.getRepoActorByDid(context.Background(), alice.Did)
	if err != nil {
		t.Fatal(err)
	}
	e, rec = newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+newHandle+`"}`, nil)
	e.Set("repo", repo)
	if err := s.handleIdentityUpdateHandle(e); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("retry got %d %s, want 200", rec.Code, rec.Body.String())
	}
	if len(p.ops) != 0 {
		t.Fatalf("expected 0 PLC ops when PLC already matches, got %d", len(p.ops))
	}
	actor, err = s.getActorByHandle(context.Background(), newHandle)
	if err != nil || actor.Did != alice.Did {
		t.Fatalf("DB handle not updated on retry: %v %v", actor, err)
	}
}

type handleUpdateRoundTripper func(*http.Request) (*http.Response, error)

func (f handleUpdateRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpdateHandleDidWebVerifiesDidDocument(t *testing.T) {
	const (
		webDid    = "did:web:alice.example.com"
		oldHandle = "alice.example.com"
		newHandle = "new.example.com"
	)

	newDidWebServer := func(t *testing.T, status int, doc *identity.DidDoc) (*Server, *identity.MemCache, <-chan *events.XRPCStreamEvent) {
		t.Helper()
		s := newTestServer(t)
		s.evtman = s.newTestEvtman(t)

		k, err := atcrypto.GeneratePrivateKeyK256()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.db.Create(context.Background(), &models.Repo{
			Did:        webDid,
			Email:      "alice@example.com",
			SigningKey: k.Bytes(),
		}, nil).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Create(context.Background(), &models.Actor{
			Did:    webDid,
			Handle: oldHandle,
		}, nil).Error; err != nil {
			t.Fatal(err)
		}

		cache := identity.NewMemCache(10)
		cli := &http.Client{Transport: handleUpdateRoundTripper(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != "https://alice.example.com/.well-known/did.json" {
				return nil, fmt.Errorf("unexpected URL: %s", r.URL.String())
			}
			var body string
			if doc != nil {
				b, err := json.Marshal(doc)
				if err != nil {
					return nil, err
				}
				body = string(b)
			}
			return &http.Response{
				StatusCode: status,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		})}
		s.passport = identity.NewPassport(cli, cache, identity.WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
			if name == "_atproto."+newHandle+"." {
				return []string{"did=" + webDid}, nil
			}
			return nil, nil
		}))

		subCtx, cancelSub := context.WithCancel(context.Background())
		t.Cleanup(cancelSub)
		evts, cancelEvt, err := s.evtman.Subscribe(subCtx, "did-web-test", func(e *events.XRPCStreamEvent) bool {
			return e.RepoIdentity != nil
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(cancelEvt)

		return s, cache, evts
	}

	callUpdate := func(t *testing.T, s *Server, handle string) (int, string) {
		t.Helper()
		repo, err := s.getRepoActorByDid(context.Background(), webDid)
		if err != nil {
			t.Fatal(err)
		}
		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+handle+`"}`, nil)
		e.Set("repo", repo)
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Fatal(err)
		}
		return rec.Code, rec.Body.String()
	}

	rejectCases := []struct {
		name       string
		status     int
		doc        *identity.DidDoc
		seedCached bool
	}{
		{
			name:   "did doc claims different handle",
			status: http.StatusOK,
			doc:    &identity.DidDoc{Id: webDid, AlsoKnownAs: []string{"at://other.example.com"}},
		},
		{
			name:   "did doc has no at:// alias",
			status: http.StatusOK,
			doc:    &identity.DidDoc{Id: webDid, AlsoKnownAs: []string{"https://alice.example.com"}},
		},
		{
			name:   "did doc first at:// alias is invalid",
			status: http.StatusOK,
			doc:    &identity.DidDoc{Id: webDid, AlsoKnownAs: []string{"at://not a handle", "at://" + newHandle}},
		},
		{
			name:   "did doc has mismatched id",
			status: http.StatusOK,
			doc:    &identity.DidDoc{Id: "did:web:evil.example.com", AlsoKnownAs: []string{"at://" + newHandle}},
		},
		{
			name:   "did doc fetch returns 404",
			status: http.StatusNotFound,
		},
		{
			name:       "stale cached did doc does not bypass live check",
			status:     http.StatusOK,
			doc:        &identity.DidDoc{Id: webDid, AlsoKnownAs: []string{"at://" + oldHandle}},
			seedCached: true,
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			s, cache, evts := newDidWebServer(t, tc.status, tc.doc)
			if tc.seedCached {
				if err := cache.PutDoc(webDid, &identity.DidDoc{Id: webDid, AlsoKnownAs: []string{"at://" + newHandle}}); err != nil {
					t.Fatal(err)
				}
			}

			code, body := callUpdate(t, s, newHandle)
			if code != http.StatusBadRequest || !strings.Contains(body, "DID is not properly configured for handle") {
				t.Fatalf("got %d %s, want 400 DID is not properly configured for handle", code, body)
			}
			actor, err := s.getActorByHandle(context.Background(), oldHandle)
			if err != nil || actor.Did != webDid {
				t.Fatalf("old handle should remain in DB: %v %v", actor, err)
			}
			select {
			case evt := <-evts:
				t.Fatalf("unexpected identity event emitted on rejection: %+v", evt.RepoIdentity)
			default:
			}
		})
	}

	t.Run("accepts matching did:web document and busts old handle", func(t *testing.T) {
		doc := &identity.DidDoc{
			Id:          webDid,
			AlsoKnownAs: []string{"https://alice.example.com", "at://New.Example.Com"},
		}
		s, cache, evts := newDidWebServer(t, http.StatusOK, doc)
		if err := cache.PutDid(oldHandle, webDid); err != nil {
			t.Fatal(err)
		}

		code, body := callUpdate(t, s, newHandle)
		if code != http.StatusOK {
			t.Fatalf("got %d %s, want 200", code, body)
		}
		actor, err := s.getActorByHandle(context.Background(), newHandle)
		if err != nil || actor.Did != webDid {
			t.Fatalf("DB handle not updated: %v %v", actor, err)
		}
		if _, ok := cache.GetDid(oldHandle); ok {
			t.Fatalf("expected old handle %q to be evicted from handle cache", oldHandle)
		}
		select {
		case evt := <-evts:
			if evt.RepoIdentity.Did != webDid || evt.RepoIdentity.Handle == nil || *evt.RepoIdentity.Handle != newHandle {
				t.Fatalf("unexpected identity event: %+v", evt.RepoIdentity)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for RepoIdentity event")
		}
	})
}
