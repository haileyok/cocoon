package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/gttp"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	"github.com/mr-tron/base58"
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
			name:      "retry preserves secondary at:// alias when PLC already updated",
			existing:  []string{"at://alice2.pds.test", "at://extra.example.com", "https://alice.example.com"},
			oldHandle: "alice.pds.test",
			newHandle: "alice2.pds.test",
			want:      []string{"at://alice2.pds.test", "at://extra.example.com", "https://alice.example.com"},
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
		{
			name:      "removes duplicate old handles so retries stay idempotent",
			existing:  []string{"at://alice.pds.test", "at://ALICE.PDS.TEST", "https://alice.example.com"},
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
			// A retry after PLC succeeds while the DB still holds oldHandle must
			// produce the exact same slice so no second PLC operation is posted.
			retry := updateHandleAlsoKnownAs(got, tc.oldHandle, tc.newHandle)
			if !reflect.DeepEqual(retry, got) {
				t.Fatalf("second pass updateHandleAlsoKnownAs(%v, %q, %q) = %v, want %v", got, tc.oldHandle, tc.newHandle, retry, got)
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
	evts, cancelEvt, err := s.evtman.Subscribe(subCtx, "update-handle-test", func(e *firehose.Event) bool {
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
		if evt.RepoIdentity.DID != alice.Did || !evt.RepoIdentity.Handle.HasVal() || evt.RepoIdentity.Handle.Val() != newHandle {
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

	// Same-handle update replays RepoIdentity without sending a redundant PLC op.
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
		t.Fatalf("same-handle replay got %d %s, want 200", rec.Code, rec.Body.String())
	}
	if len(p.ops) != 0 {
		t.Fatalf("same-handle replay sent %d PLC ops, want 0", len(p.ops))
	}
	select {
	case evt := <-evts:
		if evt.RepoIdentity.DID != alice.Did || !evt.RepoIdentity.Handle.HasVal() || evt.RepoIdentity.Handle.Val() != newHandle {
			t.Fatalf("unexpected replay identity event: %+v", evt.RepoIdentity)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for replayed RepoIdentity event")
	}

	// Retry after a real SQL failure when PLC already has the target handle AND
	// a secondary at:// alias: first attempt fails SQL with no event emitted and
	// busts DID doc cache; retry recovers with 0 PLC POSTs and preserves the alias.
	retryHandle := "alice3." + testHostname
	p.log[0].Operation.AlsoKnownAs = []string{"at://" + newHandle, "at://extra.example.com", extraAlias}
	p.ops = nil
	if err := cache.PutDoc(alice.Did, &identity.DidDoc{Id: alice.Did}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Exec(context.Background(), `CREATE TRIGGER fail_actor_update BEFORE UPDATE ON actors BEGIN SELECT RAISE(ABORT, 'injected sql failure'); END`, nil).Error; err != nil {
		t.Fatal(err)
	}

	repo, err = s.getRepoActorByDid(context.Background(), alice.Did)
	if err != nil {
		t.Fatal(err)
	}
	e, rec = newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+retryHandle+`"}`, nil)
	e.Set("repo", repo)
	if err := s.handleIdentityUpdateHandle(e); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("SQL failure got %d %s, want 500", rec.Code, rec.Body.String())
	}
	if len(p.ops) != 1 {
		t.Fatalf("expected 1 PLC op before SQL failure, got %d", len(p.ops))
	}
	wantRetryAka := []string{"at://" + retryHandle, "at://extra.example.com", extraAlias}
	if !reflect.DeepEqual(p.ops[0].AlsoKnownAs, wantRetryAka) {
		t.Fatalf("PLC alsoKnownAs = %v, want %v", p.ops[0].AlsoKnownAs, wantRetryAka)
	}
	if _, ok := cache.GetDoc(alice.Did); ok {
		t.Fatalf("expected DID doc cache to be busted after PLC succeeded and SQL failed")
	}
	select {
	case evt := <-evts:
		t.Fatalf("unexpected RepoIdentity event emitted on SQL failure: %+v", evt.RepoIdentity)
	default:
	}

	// Drop trigger, advance PLC log to reflect the accepted op, and retry: 0 PLC POSTs.
	if err := s.db.Exec(context.Background(), `DROP TRIGGER fail_actor_update`, nil).Error; err != nil {
		t.Fatal(err)
	}
	p.log[0].Operation.AlsoKnownAs = wantRetryAka
	p.ops = nil

	repo, err = s.getRepoActorByDid(context.Background(), alice.Did)
	if err != nil {
		t.Fatal(err)
	}
	e, rec = newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+retryHandle+`"}`, nil)
	e.Set("repo", repo)
	if err := s.handleIdentityUpdateHandle(e); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("retry got %d %s, want 200", rec.Code, rec.Body.String())
	}
	if len(p.ops) != 0 {
		t.Fatalf("expected 0 PLC ops on retry with secondary at:// alias, got %d", len(p.ops))
	}
	actor, err = s.getActorByHandle(context.Background(), retryHandle)
	if err != nil || actor.Did != alice.Did {
		t.Fatalf("DB handle not updated on retry: %v %v", actor, err)
	}
	select {
	case evt := <-evts:
		if evt.RepoIdentity.DID != alice.Did || !evt.RepoIdentity.Handle.HasVal() || evt.RepoIdentity.Handle.Val() != retryHandle {
			t.Fatalf("unexpected retry identity event: %+v", evt.RepoIdentity)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for retry RepoIdentity event")
	}

	// PLC rejection on SendOperation returns 500 without touching DB, cache, or firehose.
	rejectedHandle := "alice4." + testHostname
	p.status = http.StatusBadRequest
	p.ops = nil
	if err := cache.PutDid(retryHandle, alice.Did); err != nil {
		t.Fatal(err)
	}
	repo, err = s.getRepoActorByDid(context.Background(), alice.Did)
	if err != nil {
		t.Fatal(err)
	}
	e, rec = newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+rejectedHandle+`"}`, nil)
	e.Set("repo", repo)
	if err := s.handleIdentityUpdateHandle(e); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("PLC rejection got %d %s, want 500", rec.Code, rec.Body.String())
	}
	if actor, err := s.getActorByHandle(context.Background(), retryHandle); err != nil || actor.Did != alice.Did {
		t.Fatalf("DB handle changed on PLC rejection: %v %v", actor, err)
	}
	if _, ok := cache.GetDid(retryHandle); !ok {
		t.Fatalf("handle cache should not be evicted on PLC rejection")
	}
	select {
	case evt := <-evts:
		t.Fatalf("unexpected RepoIdentity event emitted on PLC rejection: %+v", evt.RepoIdentity)
	default:
	}
}

func TestUpdateHandleRawPLCAuditTombstoneAndLegacyCreate(t *testing.T) {
	newRawPLCServer := func(t *testing.T, rawAuditJSON string) (*Server, *[]plc.Operation) {
		t.Helper()
		var ops []plc.Operation
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/log/audit") {
				w.Header().Set("content-type", "application/json")
				io.WriteString(w, rawAuditJSON)
				return
			}
			if r.Method == http.MethodPost {
				var op plc.Operation
				if err := json.NewDecoder(r.Body).Decode(&op); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				ops = append(ops, op)
				w.WriteHeader(http.StatusOK)
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(srv.Close)

		s := newTestServer(t)
		rk, err := atcrypto.GeneratePrivateKeyK256()
		if err != nil {
			t.Fatal(err)
		}
		client, err := plc.NewClient(&plc.ClientArgs{
			H:           srv.Client(),
			Service:     srv.URL,
			PdsHostname: testHostname,
			RotationKey: rk.Bytes(),
		})
		if err != nil {
			t.Fatal(err)
		}
		s.plcClient = client
		s.evtman = s.newTestEvtman(t)
		s.passport = identity.NewPassport(srv.Client(), identity.NewMemCache(10), identity.WithPlcURL(srv.URL))
		return s, &ops
	}

	t.Run("rejects raw plc_tombstone audit entry", func(t *testing.T) {
		raw := `[{"did":"did:plc:tomb","cid":"bafyreitomb","nullified":false,"operation":{"type":"plc_tombstone","prev":"bafyreigen","sig":"abc"}}]`
		s, ops := newRawPLCServer(t, raw)
		acct := s.createTestAccount(t, "alice."+testHostname)
		repo, err := s.getRepoActorByDid(context.Background(), acct.Did)
		if err != nil {
			t.Fatal(err)
		}
		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"alice2.`+testHostname+`"}`, nil)
		e.Set("repo", repo)
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "tombstoned") {
			t.Fatalf("got %d %s, want 400 tombstoned", rec.Code, rec.Body.String())
		}
		if len(*ops) != 0 {
			t.Fatalf("expected 0 PLC ops for tombstoned DID, got %d", len(*ops))
		}
	})

	t.Run("normalizes raw legacy create genesis op", func(t *testing.T) {
		raw := `[{"did":"did:plc:legacy","cid":"bafyreigen","nullified":false,"operation":{"type":"create","signingKey":"did:key:zSig","recoveryKey":"did:key:zRec","handle":"alice.` + testHostname + `","service":"` + testHostname + `","prev":null,"sig":"abc"}}]`
		s, ops := newRawPLCServer(t, raw)
		acct := s.createTestAccount(t, "alice."+testHostname)
		repo, err := s.getRepoActorByDid(context.Background(), acct.Did)
		if err != nil {
			t.Fatal(err)
		}
		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"alice2.`+testHostname+`"}`, nil)
		e.Set("repo", repo)
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("got %d %s, want 200", rec.Code, rec.Body.String())
		}
		if len(*ops) != 1 {
			t.Fatalf("expected 1 PLC op, got %d", len(*ops))
		}
		op := (*ops)[0]
		if !reflect.DeepEqual(op.AlsoKnownAs, []string{"at://alice2." + testHostname}) {
			t.Fatalf("AlsoKnownAs = %v", op.AlsoKnownAs)
		}
		if op.VerificationMethods["atproto"] != "did:key:zSig" {
			t.Fatalf("VerificationMethods = %v", op.VerificationMethods)
		}
		if !reflect.DeepEqual(op.RotationKeys, []string{"did:key:zRec", "did:key:zSig"}) {
			t.Fatalf("RotationKeys = %v", op.RotationKeys)
		}
		if got := op.Services["atproto_pds"]; got.Type != "AtprotoPersonalDataServer" || got.Endpoint != "https://"+testHostname {
			t.Fatalf("atproto_pds service = %+v", got)
		}
	})

	t.Run("skips trailing nullified audit entry", func(t *testing.T) {
		raw := `[
			{"did":"did:plc:active","cid":"bafyactive","nullified":false,"operation":{"type":"plc_operation","alsoKnownAs":["at://alice.` + testHostname + `","https://alice.example.com"],"rotationKeys":["did:key:zRec"],"verificationMethods":{"atproto":"did:key:zSig"},"services":{"atproto_pds":{"type":"AtprotoPersonalDataServer","endpoint":"https://` + testHostname + `"}},"prev":null,"sig":"abc"}},
			{"did":"did:plc:active","cid":"bafynullified","nullified":true,"operation":{"type":"plc_tombstone","prev":"bafyactive","sig":"def"}}
		]`
		s, ops := newRawPLCServer(t, raw)
		acct := s.createTestAccount(t, "alice."+testHostname)
		repo, err := s.getRepoActorByDid(context.Background(), acct.Did)
		if err != nil {
			t.Fatal(err)
		}
		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"alice2.`+testHostname+`"}`, nil)
		e.Set("repo", repo)
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("got %d %s, want 200", rec.Code, rec.Body.String())
		}
		if len(*ops) != 1 {
			t.Fatalf("expected 1 PLC op, got %d", len(*ops))
		}
		if (*ops)[0].Prev == nil || *(*ops)[0].Prev != "bafyactive" {
			t.Fatalf("Prev = %v, want bafyactive", (*ops)[0].Prev)
		}
		if !reflect.DeepEqual((*ops)[0].AlsoKnownAs, []string{"at://alice2." + testHostname, "https://alice.example.com"}) {
			t.Fatalf("AlsoKnownAs = %v", (*ops)[0].AlsoKnownAs)
		}
	})
}

type handleUpdateRoundTripper func(*http.Request) (*http.Response, error)

func (f handleUpdateRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpdateHandleDidWebVerifiesDidDocument(t *testing.T) {
	const (
		webDid    = "did:web:alice.example.com"
		oldHandle = "alice.example.com"
		newHandle = "new.example.com"
	)

	validKey, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	validPub, err := validKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	validMethods := []identity.DidDocVerificationMethod{{
		Id:                 webDid + "#atproto",
		Type:               "Multikey",
		Controller:         webDid,
		PublicKeyMultibase: validPub.Multibase(),
	}}
	validServices := []identity.DidDocService{{
		Id:              "#atproto_pds",
		Type:            "AtprotoPersonalDataServer",
		ServiceEndpoint: "https://" + testHostname,
	}}

	newDidWebServer := func(t *testing.T, status int, doc *identity.DidDoc) (*Server, *identity.MemCache, <-chan *firehose.Event) {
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
		evts, cancelEvt, err := s.evtman.Subscribe(subCtx, "did-web-test", func(e *firehose.Event) bool {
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
		wantCode   int
		wantSubstr string
		doc        *identity.DidDoc
	}{
		{
			name:       "did doc first valid handle mismatches",
			status:     http.StatusOK,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
			doc: &identity.DidDoc{
				Id:                  webDid,
				AlsoKnownAs:         []string{"at://other.example.com", "at://" + newHandle},
				VerificationMethods: validMethods,
				Service:             validServices,
			},
		},
		{
			name:       "did doc has no at:// alias",
			status:     http.StatusOK,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
			doc: &identity.DidDoc{
				Id:                  webDid,
				AlsoKnownAs:         []string{"https://alice.example.com"},
				VerificationMethods: validMethods,
				Service:             validServices,
			},
		},
		{
			name:       "did doc has mismatched id",
			status:     http.StatusOK,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
			doc: &identity.DidDoc{
				Id:                  "did:web:evil.example.com",
				AlsoKnownAs:         []string{"at://" + newHandle},
				VerificationMethods: validMethods,
				Service:             validServices,
			},
		},
		{
			name:       "did doc missing signing key",
			status:     http.StatusOK,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
			doc: &identity.DidDoc{
				Id:          webDid,
				AlsoKnownAs: []string{"at://" + newHandle},
				Service:     validServices,
			},
		},
		{
			name:       "did doc unparseable signing key",
			status:     http.StatusOK,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
			doc: &identity.DidDoc{
				Id:          webDid,
				AlsoKnownAs: []string{"at://" + newHandle},
				VerificationMethods: []identity.DidDocVerificationMethod{{
					Id:                 "#atproto",
					Type:               "Multikey",
					Controller:         webDid,
					PublicKeyMultibase: "not-a-multikey",
				}},
				Service: validServices,
			},
		},
		{
			name:       "did doc unsupported signing key type",
			status:     http.StatusOK,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
			doc: &identity.DidDoc{
				Id:          webDid,
				AlsoKnownAs: []string{"at://" + newHandle},
				VerificationMethods: []identity.DidDocVerificationMethod{{
					Id:                 "#atproto",
					Type:               "Ed25519VerificationKey2020",
					Controller:         webDid,
					PublicKeyMultibase: validPub.Multibase(),
				}},
				Service: validServices,
			},
		},
		{
			name:       "did doc signing key controller mismatch",
			status:     http.StatusOK,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
			doc: &identity.DidDoc{
				Id:          webDid,
				AlsoKnownAs: []string{"at://" + newHandle},
				VerificationMethods: []identity.DidDocVerificationMethod{{
					Id:                 "#atproto",
					Type:               "Multikey",
					Controller:         "did:web:other.example.com",
					PublicKeyMultibase: validPub.Multibase(),
				}},
				Service: validServices,
			},
		},
		{
			name:       "did doc missing pds service",
			status:     http.StatusOK,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
			doc: &identity.DidDoc{
				Id:                  webDid,
				AlsoKnownAs:         []string{"at://" + newHandle},
				VerificationMethods: validMethods,
			},
		},
		{
			name:       "did doc pds service missing hostname",
			status:     http.StatusOK,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
			doc: &identity.DidDoc{
				Id:                  webDid,
				AlsoKnownAs:         []string{"at://" + newHandle},
				VerificationMethods: validMethods,
				Service: []identity.DidDocService{{
					Id:              "#atproto_pds",
					Type:            "AtprotoPersonalDataServer",
					ServiceEndpoint: "https://:443",
				}},
			},
		},
		{
			name:       "did doc pds service invalid port",
			status:     http.StatusOK,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
			doc: &identity.DidDoc{
				Id:                  webDid,
				AlsoKnownAs:         []string{"at://" + newHandle},
				VerificationMethods: validMethods,
				Service: []identity.DidDocService{{
					Id:              "#atproto_pds",
					Type:            "AtprotoPersonalDataServer",
					ServiceEndpoint: "https://pds.test:99999",
				}},
			},
		},
		{
			name:       "did doc pds service trailing empty port",
			status:     http.StatusOK,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
			doc: &identity.DidDoc{
				Id:                  webDid,
				AlsoKnownAs:         []string{"at://" + newHandle},
				VerificationMethods: validMethods,
				Service: []identity.DidDocService{{
					Id:              "#atproto_pds",
					Type:            "AtprotoPersonalDataServer",
					ServiceEndpoint: "https://pds.test:",
				}},
			},
		},
		{
			name:       "did doc fetch returns 404",
			status:     http.StatusNotFound,
			wantCode:   http.StatusBadRequest,
			wantSubstr: "DID is not properly configured for handle",
		},
		{
			name:       "transient 429 returns 500 instead of 400",
			status:     http.StatusTooManyRequests,
			wantCode:   http.StatusInternalServerError,
			wantSubstr: "Internal server error",
		},
		{
			name:       "transient 503 returns 500 instead of 400",
			status:     http.StatusServiceUnavailable,
			wantCode:   http.StatusInternalServerError,
			wantSubstr: "Internal server error",
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			s, cache, evts := newDidWebServer(t, tc.status, tc.doc)
			prevCached := &identity.DidDoc{
				Id:                  webDid,
				AlsoKnownAs:         []string{"at://" + oldHandle},
				VerificationMethods: validMethods,
				Service:             validServices,
			}
			if err := cache.PutDoc(webDid, prevCached); err != nil {
				t.Fatal(err)
			}

			code, body := callUpdate(t, s, newHandle)
			if code != tc.wantCode || !strings.Contains(body, tc.wantSubstr) {
				t.Fatalf("got %d %s, want %d containing %q", code, body, tc.wantCode, tc.wantSubstr)
			}
			// Rejected live checks must not overwrite or pollute the cached DID document.
			if gotCached, ok := cache.GetDoc(webDid); !ok || !reflect.DeepEqual(gotCached, prevCached) {
				t.Fatalf("cached DID doc was modified on rejection: %+v (ok=%v)", gotCached, ok)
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

	t.Run("accepts matching did:web document skipping malformed at:// alias", func(t *testing.T) {
		doc := &identity.DidDoc{
			Id:                  webDid,
			AlsoKnownAs:         []string{"https://alice.example.com", "at://not a handle", "at://New.Example.Com"},
			VerificationMethods: validMethods,
			Service:             validServices,
		}
		s, cache, evts := newDidWebServer(t, http.StatusOK, doc)
		if err := cache.PutDoc(webDid, &identity.DidDoc{
			Id:                  webDid,
			AlsoKnownAs:         []string{"at://" + oldHandle},
			VerificationMethods: validMethods,
			Service:             validServices,
		}); err != nil {
			t.Fatal(err)
		}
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
		if _, ok := cache.GetDoc(webDid); ok {
			t.Fatalf("expected DID doc %q to be evicted from doc cache", webDid)
		}
		if _, ok := cache.GetDid(oldHandle); ok {
			t.Fatalf("expected old handle %q to be evicted from handle cache", oldHandle)
		}
		select {
		case evt := <-evts:
			if evt.RepoIdentity.DID != webDid || !evt.RepoIdentity.Handle.HasVal() || evt.RepoIdentity.Handle.Val() != newHandle {
				t.Fatalf("unexpected identity event: %+v", evt.RepoIdentity)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for RepoIdentity event")
		}
	})

	legacyK256Multibase := "z" + base58.Encode(validPub.(*atcrypto.PublicKeyK256).UncompressedBytes())
	p256Priv, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	p256Pub, err := p256Priv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	legacyP256Multibase := "z" + base58.Encode(p256Pub.(*atcrypto.PublicKeyP256).UncompressedBytes())

	rawAcceptCases := []struct {
		name           string
		raw            string
		wantRoundTrips []string
	}{
		{
			name: "raw json string @context, object-valued unrelated serviceEndpoint, and legacy k256 key",
			raw: fmt.Sprintf(`{
				"@context": "https://www.w3.org/ns/did/v1",
				"id": %q,
				"alsoKnownAs": ["at://%s"],
				"verificationMethod": [{
					"id": "%s#atproto",
					"type": "EcdsaSecp256k1VerificationKey2019",
					"controller": %q,
					"publicKeyMultibase": %q
				}],
				"service": [
					{
						"id": "#linked",
						"type": "LinkedDomains",
						"serviceEndpoint": {"origins": ["https://alice.example.com"]}
					},
					{
						"id": "#atproto_pds",
						"type": "AtprotoPersonalDataServer",
						"serviceEndpoint": "https://%s:8443"
					}
				]
			}`, webDid, newHandle, webDid, webDid, legacyK256Multibase, testHostname),
			wantRoundTrips: []string{
				`"@context":"https://www.w3.org/ns/did/v1"`,
				`"serviceEndpoint":{"origins":["https://alice.example.com"]}`,
			},
		},
		{
			name: "raw json array @context with inline object, null reset, array unrelated serviceEndpoint, and legacy p256 key",
			raw: fmt.Sprintf(`{
				"@context": ["https://www.w3.org/ns/did/v1", null, {"@vocab": "https://example.com/vocab#"}],
				"id": %q,
				"alsoKnownAs": ["at://%s"],
				"verificationMethod": [{
					"id": "#atproto",
					"type": "EcdsaSecp256r1VerificationKey2019",
					"controller": %q,
					"publicKeyMultibase": %q
				}],
				"service": [
					{
						"id": "#linked-list",
						"type": "LinkedDomains",
						"serviceEndpoint": ["https://a.example.com", "https://b.example.com"]
					},
					{
						"id": "%s#atproto_pds",
						"type": "AtprotoPersonalDataServer",
						"serviceEndpoint": "https://%s"
					}
				]
			}`, webDid, newHandle, webDid, legacyP256Multibase, webDid, testHostname),
			wantRoundTrips: []string{
				`"@context":["https://www.w3.org/ns/did/v1",null,{"@vocab":"https://example.com/vocab#"}]`,
				`"serviceEndpoint":["https://a.example.com","https://b.example.com"]`,
			},
		},
		{
			name: "raw json array @context with standalone null reset",
			raw: fmt.Sprintf(`{
				"@context": ["https://www.w3.org/ns/did/v1", null],
				"id": %q,
				"alsoKnownAs": ["at://%s"],
				"verificationMethod": [{
					"id": "#atproto",
					"type": "Multikey",
					"controller": %q,
					"publicKeyMultibase": %q
				}],
				"service": [{
					"id": "#atproto_pds",
					"type": "AtprotoPersonalDataServer",
					"serviceEndpoint": "https://%s"
				}]
			}`, webDid, newHandle, webDid, validPub.Multibase(), testHostname),
			wantRoundTrips: []string{
				`"@context":["https://www.w3.org/ns/did/v1",null]`,
			},
		},
	}

	rawRejectCases := []struct {
		name string
		raw  string
	}{
		{
			name: "raw json @context array with invalid numeric entry",
			raw: fmt.Sprintf(`{
				"@context": ["https://www.w3.org/ns/did/v1", 123],
				"id": %q,
				"alsoKnownAs": ["at://%s"],
				"verificationMethod": [{
					"id": "#atproto",
					"type": "Multikey",
					"controller": %q,
					"publicKeyMultibase": %q
				}],
				"service": [{
					"id": "#atproto_pds",
					"type": "AtprotoPersonalDataServer",
					"serviceEndpoint": "https://%s"
				}]
			}`, webDid, newHandle, webDid, validPub.Multibase(), testHostname),
		},
		{
			name: "raw json object-valued serviceEndpoint on #atproto_pds itself",
			raw: fmt.Sprintf(`{
				"@context": "https://www.w3.org/ns/did/v1",
				"id": %q,
				"alsoKnownAs": ["at://%s"],
				"verificationMethod": [{
					"id": "#atproto",
					"type": "Multikey",
					"controller": %q,
					"publicKeyMultibase": %q
				}],
				"service": [{
					"id": "#atproto_pds",
					"type": "AtprotoPersonalDataServer",
					"serviceEndpoint": {"uri": "https://%s"}
				}]
			}`, webDid, newHandle, webDid, validPub.Multibase(), testHostname),
		},
		{
			name: "raw json malformed body",
			raw:  `{"id": "did:web:alice.example.com",`,
		},
	}

	for _, tc := range rawRejectCases {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := newDidWebServer(t, http.StatusOK, nil)
			cli := &http.Client{Transport: handleUpdateRoundTripper(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(tc.raw)),
					Header:     make(http.Header),
				}, nil
			})}
			s.passport = identity.NewPassport(cli, identity.NewMemCache(10), identity.WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
				if name == "_atproto."+newHandle+"." {
					return []string{"did=" + webDid}, nil
				}
				return nil, nil
			}))

			code, body := callUpdate(t, s, newHandle)
			if code != http.StatusBadRequest || !strings.Contains(body, "DID is not properly configured for handle") {
				t.Fatalf("got %d %s, want 400 DID is not properly configured for handle", code, body)
			}
		})
	}

	for _, tc := range rawAcceptCases {
		t.Run(tc.name, func(t *testing.T) {
			s, _, evts := newDidWebServer(t, http.StatusOK, nil)
			cli := &http.Client{Transport: handleUpdateRoundTripper(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() != "https://alice.example.com/.well-known/did.json" {
					return nil, fmt.Errorf("unexpected URL: %s", r.URL.String())
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(tc.raw)),
					Header:     make(http.Header),
				}, nil
			})}
			s.passport = identity.NewPassport(cli, identity.NewMemCache(10), identity.WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
				if name == "_atproto."+newHandle+"." {
					return []string{"did=" + webDid}, nil
				}
				return nil, nil
			}))

			code, body := callUpdate(t, s, newHandle)
			if code != http.StatusOK {
				t.Fatalf("got %d %s, want 200", code, body)
			}
			actor, err := s.getActorByHandle(context.Background(), newHandle)
			if err != nil || actor.Did != webDid {
				t.Fatalf("DB handle not updated: %v %v", actor, err)
			}
			// Verify describeRepo round-trips inline JSON-LD contexts and
			// structured serviceEndpoint values without discarding them.
			descCtx, descRec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.repo.describeRepo?repo="+webDid, "", nil)
			if err := s.handleDescribeRepo(descCtx); err != nil {
				t.Fatal(err)
			}
			if descRec.Code != http.StatusOK {
				t.Fatalf("describeRepo got %d %s, want 200", descRec.Code, descRec.Body.String())
			}
			for _, want := range tc.wantRoundTrips {
				if !strings.Contains(descRec.Body.String(), want) {
					t.Fatalf("describeRepo body = %s, want substring %s", descRec.Body.String(), want)
				}
			}
			select {
			case evt := <-evts:
				if evt.RepoIdentity.DID != webDid || !evt.RepoIdentity.Handle.HasVal() || evt.RepoIdentity.Handle.Val() != newHandle {
					t.Fatalf("unexpected identity event: %+v", evt.RepoIdentity)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for RepoIdentity event")
			}
		})
	}
}

func TestUpdateHandleRechecksTakedownAndSessionVersionUnderLock(t *testing.T) {
	t.Run("rejects account taken down after auth", func(t *testing.T) {
		s := newTestServer(t)
		p := newPlcTestServer(t)
		s.attachPlcClient(t, p)
		alice := s.createTestAccount(t, "alice."+testHostname)
		p.log = identity.DidAuditLog{{
			Did: alice.Did,
			Cid: "bafyprev",
			Operation: identity.DidLogEntry{
				Type:        "plc_operation",
				AlsoKnownAs: []string{"at://" + alice.Handle},
			},
		}}

		// Snapshot repo before takedown (simulating auth middleware running before lock).
		staleRepo := mustRepoActor(t, s, alice.Did)
		ref := "moderation-ref"
		if err := s.setRepoTakedown(context.Background(), alice.Did, true, &ref); err != nil {
			t.Fatal(err)
		}

		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"alice2.`+testHostname+`"}`, nil)
		e.Set("repo", staleRepo)
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "AccountTakedown") {
			t.Fatalf("got %d %s, want 400 AccountTakedown", rec.Code, rec.Body.String())
		}
		if len(p.ops) != 0 {
			t.Fatalf("expected 0 PLC ops after takedown, got %d", len(p.ops))
		}
	})

	t.Run("rejects stale session version after auth", func(t *testing.T) {
		s := newTestServer(t)
		p := newPlcTestServer(t)
		s.attachPlcClient(t, p)
		alice := s.createTestAccount(t, "alice."+testHostname)
		p.log = identity.DidAuditLog{{
			Did: alice.Did,
			Cid: "bafyprev",
			Operation: identity.DidLogEntry{
				Type:        "plc_operation",
				AlsoKnownAs: []string{"at://" + alice.Handle},
			},
		}}

		staleRepo := mustRepoActor(t, s, alice.Did)
		if err := s.db.Exec(context.Background(), "UPDATE repos SET session_version = session_version + 1 WHERE did = ?", nil, alice.Did).Error; err != nil {
			t.Fatal(err)
		}

		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"alice2.`+testHostname+`"}`, nil)
		e.Set("repo", staleRepo)
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "InvalidToken") {
			t.Fatalf("got %d %s, want 400 InvalidToken", rec.Code, rec.Body.String())
		}
		if len(p.ops) != 0 {
			t.Fatalf("expected 0 PLC ops after session version bump, got %d", len(p.ops))
		}
	})
}

// A handle update waits on the PLC directory. The account's other writes must
// not wait behind it, a second handle update for the account must, and a
// takedown that lands meanwhile must leave the handle unchanged.
func TestUpdateHandleHoldsOnlyTheHandleLockAcrossPLC(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	p := newPlcTestServer(t)
	alice := s.createTestAccount(t, "alice."+testHostname)
	p.log = identity.DidAuditLog{{
		Did: alice.Did,
		Cid: "bafyprev",
		Operation: identity.DidLogEntry{
			Type:        "plc_operation",
			AlsoKnownAs: []string{"at://" + alice.Handle},
		},
	}}
	sending, release := make(chan struct{}), make(chan struct{})
	finish := sync.OnceFunc(func() { close(release) })
	defer finish()
	var first sync.Once
	rk, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	s.plcClient, err = plc.NewClient(&plc.ClientArgs{
		H: &http.Client{Transport: handleUpdateRoundTripper(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost {
				first.Do(func() { close(sending) })
				<-release
			}
			return p.srv.Client().Transport.RoundTrip(r)
		})},
		Service:     p.srv.URL,
		PdsHostname: testHostname,
		RotationKey: rk.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}

	update := func(handle string) chan *httptest.ResponseRecorder {
		done := make(chan *httptest.ResponseRecorder, 1)
		repo := mustRepoActor(t, s, alice.Did)
		go func() {
			e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+handle+`"}`, nil)
			e.Set("repo", repo)
			if err := s.handleIdentityUpdateHandle(e); err != nil {
				t.Error(err)
			}
			done <- rec
		}()
		return done
	}

	firstUpdate := update("alice2." + testHostname)
	select {
	case <-sending:
	case <-time.After(5 * time.Second):
		t.Fatal("handle update never reached the PLC directory")
	}

	// The account write lock is free while the PLC request is in flight.
	locked := make(chan func(), 1)
	go func() { locked <- s.lockRepoWrite(alice.Did) }()
	select {
	case unlock := <-locked:
		unlock()
	case <-time.After(2 * time.Second):
		t.Fatal("account write lock is held across the PLC request")
	}

	// A second handle update for the same account waits for the first.
	secondUpdate := update("alice3." + testHostname)
	select {
	case rec := <-secondUpdate:
		t.Fatalf("second handle update did not wait: %d %s", rec.Code, rec.Body.String())
	case <-time.After(200 * time.Millisecond):
	}

	// The takedown takes the write lock, so it also proves that lock is free.
	ref := "moderation-ref"
	if err := s.setRepoTakedown(context.Background(), alice.Did, true, &ref); err != nil {
		t.Fatal(err)
	}
	finish()
	for name, done := range map[string]chan *httptest.ResponseRecorder{"first": firstUpdate, "second": secondUpdate} {
		select {
		case rec := <-done:
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "AccountTakedown") {
				t.Fatalf("%s update: got %d %s, want 400 AccountTakedown", name, rec.Code, rec.Body.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s update did not finish", name)
		}
	}
	if got := mustRepoActor(t, s, alice.Did).Handle; got != alice.Handle {
		t.Fatalf("handle = %q after takedown, want it unchanged (%q)", got, alice.Handle)
	}
	if len(p.ops) != 1 {
		t.Fatalf("PLC ops = %d, want only the first update's", len(p.ops))
	}
}

func TestUpdateHandleConcurrentCollisionReturnsHandleNotAvailable(t *testing.T) {
	s := newTestServer(t)
	sqlDB, err := s.db.Client().DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)

	alice := s.createTestAccount(t, "alice."+testHostname)
	bob := s.createTestAccount(t, "bob."+testHostname)
	target := "contested." + testHostname

	// Synchronize both accounts inside PLC SendOperation so both pass the
	// pre-PLC availability check and race at the DB UPDATE.
	var (
		mu       sync.Mutex
		arrived  int
		bothHere = make(chan struct{})
	)
	plcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/log/audit"):
			did := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/log/audit")
			handle := alice.Handle
			if did == bob.Did {
				handle = bob.Handle
			}
			_ = json.NewEncoder(w).Encode(identity.DidAuditLog{{
				Did: did,
				Cid: "bafyprev",
				Operation: identity.DidLogEntry{
					Type:        "plc_operation",
					AlsoKnownAs: []string{"at://" + handle},
				},
			}})
		case r.Method == http.MethodPost:
			mu.Lock()
			arrived++
			if arrived == 2 {
				close(bothHere)
			}
			mu.Unlock()
			select {
			case <-bothHere:
			case <-time.After(3 * time.Second):
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(plcSrv.Close)

	rk, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	client, err := plc.NewClient(&plc.ClientArgs{
		H:           plcSrv.Client(),
		Service:     plcSrv.URL,
		PdsHostname: testHostname,
		RotationKey: rk.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	s.plcClient = client
	cache := identity.NewMemCache(20)
	s.passport = identity.NewPassport(plcSrv.Client(), cache, identity.WithPlcURL(plcSrv.URL))
	_ = cache.PutDoc(alice.Did, &identity.DidDoc{Id: alice.Did})
	_ = cache.PutDoc(bob.Did, &identity.DidDoc{Id: bob.Did})

	// Both accounts can still submit PLC operations when racing concurrently
	// under separate per-DID locks. The database UNIQUE index enforces
	// exclusive local ownership and returns HandleNotAvailable to the loser,
	// whose cached DID doc is busted; the losing account may need to reassert
	// its previous handle on PLC.
	aliceRepo := mustRepoActor(t, s, alice.Did)
	bobRepo := mustRepoActor(t, s, bob.Did)

	type outcome struct {
		did  string
		code int
		body string
	}
	results := make(chan outcome, 2)
	run := func(repo *models.RepoActor) {
		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+target+`"}`, nil)
		e.Set("repo", repo)
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Errorf("unexpected handler error for %s: %v", repo.Repo.Did, err)
		}
		results <- outcome{did: repo.Repo.Did, code: rec.Code, body: rec.Body.String()}
	}

	go run(aliceRepo)
	go run(bobRepo)

	r1, r2 := <-results, <-results
	var winner, loser outcome
	switch {
	case r1.code == http.StatusOK && r2.code == http.StatusBadRequest:
		winner, loser = r1, r2
	case r2.code == http.StatusOK && r1.code == http.StatusBadRequest:
		winner, loser = r2, r1
	default:
		t.Fatalf("expected one 200 and one 400, got %+v and %+v", r1, r2)
	}
	if !strings.Contains(loser.body, "HandleNotAvailable") {
		t.Fatalf("loser body = %q, want HandleNotAvailable", loser.body)
	}

	actor, err := s.getActorByHandle(context.Background(), target)
	if err != nil || actor.Did != winner.did {
		t.Fatalf("target handle owner = %+v (%v), want %s", actor, err, winner.did)
	}
	// Both accounts posted to PLC, so both cached DID docs must have been busted.
	if _, ok := cache.GetDoc(alice.Did); ok {
		t.Fatalf("expected alice cached DID doc to be evicted")
	}
	if _, ok := cache.GetDoc(bob.Did); ok {
		t.Fatalf("expected bob cached DID doc to be evicted")
	}
}

type genericTimeoutError struct{}

func (genericTimeoutError) Error() string   { return "i/o timeout" }
func (genericTimeoutError) Timeout() bool   { return true }
func (genericTimeoutError) Temporary() bool { return true }

func TestIsDidDocMisconfiguredError(t *testing.T) {
	syntaxErr := json.Unmarshal([]byte("{"), &struct{}{})
	var dst int
	typeErr := json.Unmarshal([]byte(`"not-an-int"`), &dst)

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "blocked IP policy", err: fmt.Errorf("%w: 127.0.0.1", gttp.ErrBlockedByIPPolicy), want: true},
		{name: "wrapped DNS NXDOMAIN", err: fmt.Errorf("%w: resolve dead.example: %w", gttp.ErrBlockedByIPPolicy, &net.DNSError{Err: "no such host", IsNotFound: true}), want: true},
		{name: "wrapped transient DNS SERVFAIL", err: fmt.Errorf("%w: resolve alice.example: %w", gttp.ErrBlockedByIPPolicy, &net.DNSError{Err: "server misbehaving"}), want: false},
		{name: "wrapped DNS timeout", err: fmt.Errorf("%w: resolve alice.example: %w", gttp.ErrBlockedByIPPolicy, &net.DNSError{Err: "i/o timeout", IsTimeout: true}), want: false},
		{name: "url.Error wrapping gttp multi-error with generic timeout", err: &url.Error{Op: "Get", URL: "https://alice.example.com/.well-known/did.json", Err: fmt.Errorf("%w: resolve alice.example.com: %w", gttp.ErrBlockedByIPPolicy, genericTimeoutError{})}, want: false},
		{name: "wrapped context canceled", err: fmt.Errorf("%w: %w", gttp.ErrBlockedByIPPolicy, context.Canceled), want: false},
		{name: "wrapped context deadline exceeded", err: fmt.Errorf("%w: %w", gttp.ErrBlockedByIPPolicy, context.DeadlineExceeded), want: false},
		{name: "response too large", err: gttp.ErrResponseTooLarge, want: true},
		{name: "decompression bomb", err: gttp.ErrDecompressionBomb, want: true},
		{name: "redirect loop", err: gttp.ErrRedirectLoop, want: true},
		{name: "too many redirects", err: gttp.ErrTooManyRedirects, want: true},
		{name: "scheme downgrade", err: gttp.ErrSchemeDowngrade, want: true},
		{name: "HTTP 404", err: &identity.FetchStatusError{StatusCode: http.StatusNotFound}, want: true},
		{name: "HTTP 408 timeout", err: &identity.FetchStatusError{StatusCode: http.StatusRequestTimeout}, want: false},
		{name: "HTTP 429 rate limit", err: &identity.FetchStatusError{StatusCode: http.StatusTooManyRequests}, want: false},
		{name: "HTTP 503", err: &identity.FetchStatusError{StatusCode: http.StatusServiceUnavailable}, want: false},
		{name: "JSON syntax error", err: syntaxErr, want: true},
		{name: "JSON type error", err: typeErr, want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isDidDocMisconfiguredError(tc.err); got != tc.want {
				t.Fatalf("isDidDocMisconfiguredError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestUpdateHandlePostPLCCancellationAndMissingRow(t *testing.T) {
	t.Run("commits local DB update even if client cancels right after PLC accepts", func(t *testing.T) {
		s := newTestServer(t)
		alice := s.createTestAccount(t, "alice."+testHostname)
		newHandle := "alice2." + testHostname

		reqCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		plcClient := &http.Client{Transport: handleUpdateRoundTripper(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/log/audit"):
				body, err := json.Marshal(identity.DidAuditLog{{
					Did: alice.Did,
					Cid: "bafyprev",
					Operation: identity.DidLogEntry{
						Type:        "plc_operation",
						AlsoKnownAs: []string{"at://" + alice.Handle},
					},
				}})
				if err != nil {
					return nil, err
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(string(body))),
					Header:     make(http.Header),
				}, nil
			case r.Method == http.MethodPost:
				// Simulate the client disconnecting right after PLC accepts the op.
				cancel()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("")),
					Header:     make(http.Header),
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("")),
					Header:     make(http.Header),
				}, nil
			}
		})}

		rk, err := atcrypto.GeneratePrivateKeyK256()
		if err != nil {
			t.Fatal(err)
		}
		client, err := plc.NewClient(&plc.ClientArgs{
			H:           plcClient,
			Service:     "http://plc.test",
			PdsHostname: testHostname,
			RotationKey: rk.Bytes(),
		})
		if err != nil {
			t.Fatal(err)
		}
		s.plcClient = client

		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+newHandle+`"}`, nil)
		e.SetRequest(e.Request().WithContext(reqCtx))
		e.Set("repo", mustRepoActor(t, s, alice.Did))
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("got %d %s, want 200", rec.Code, rec.Body.String())
		}
		actor, err := s.getActorByHandle(context.Background(), newHandle)
		if err != nil || actor.Did != alice.Did {
			t.Fatalf("expected DB handle %q to commit despite late cancel: %+v %v", newHandle, actor, err)
		}
	})

	t.Run("busts cached DID doc when RowsAffected is not 1 after PLC commit", func(t *testing.T) {
		s := newTestServer(t)
		alice := s.createTestAccount(t, "alice."+testHostname)
		newHandle := "alice2." + testHostname

		plcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/log/audit"):
				_ = json.NewEncoder(w).Encode(identity.DidAuditLog{{
					Did: alice.Did,
					Cid: "bafyprev",
					Operation: identity.DidLogEntry{
						Type:        "plc_operation",
						AlsoKnownAs: []string{"at://" + alice.Handle},
					},
				}})
			case r.Method == http.MethodPost:
				// Remove the actor row out-of-band after PLC commits so UPDATE affects 0 rows.
				_ = s.db.Exec(context.Background(), "DELETE FROM actors WHERE did = ?", nil, alice.Did).Error
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(plcSrv.Close)

		rk, err := atcrypto.GeneratePrivateKeyK256()
		if err != nil {
			t.Fatal(err)
		}
		client, err := plc.NewClient(&plc.ClientArgs{
			H:           plcSrv.Client(),
			Service:     plcSrv.URL,
			PdsHostname: testHostname,
			RotationKey: rk.Bytes(),
		})
		if err != nil {
			t.Fatal(err)
		}
		s.plcClient = client
		cache := identity.NewMemCache(10)
		s.passport = identity.NewPassport(plcSrv.Client(), cache, identity.WithPlcURL(plcSrv.URL))
		if err := cache.PutDoc(alice.Did, &identity.DidDoc{Id: alice.Did}); err != nil {
			t.Fatal(err)
		}

		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"`+newHandle+`"}`, nil)
		e.Set("repo", mustRepoActor(t, s, alice.Did))
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("got %d %s, want 500", rec.Code, rec.Body.String())
		}
		if _, ok := cache.GetDoc(alice.Did); ok {
			t.Fatalf("expected cached DID doc to be evicted when RowsAffected != 1 after PLC commit")
		}
	})
}
