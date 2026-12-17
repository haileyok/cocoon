package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// seedLocalIdentity makes the passport resolve acct's handle to its DID and
// its DID document to the signing key this PDS holds for it, as production
// does for a locally hosted account.
func seedLocalIdentity(t *testing.T, s *Server, acct *testAccount) {
	t.Helper()
	k, err := atcrypto.ParsePrivateK256(acct.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey()
	cache := identity.NewMemCache(10)
	if err := cache.PutDid(acct.Handle, acct.Did); err != nil {
		t.Fatal(err)
	}
	doc := &identity.DidDoc{
		Id:          acct.Did,
		AlsoKnownAs: []string{"at://" + acct.Handle},
		VerificationMethods: []identity.DidDocVerificationMethod{{
			Id: acct.Did + "#atproto", Type: "Multikey", Controller: acct.Did, PublicKeyMultibase: pub.Multibase(),
		}},
	}
	if err := cache.PutDoc(acct.Did, doc); err != nil {
		t.Fatal(err)
	}
	// A signature that fails is tried again with a fresh document.
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(plc.Close)
	s.passport = identity.NewPassport(nil, cache, identity.WithPlcURL(plc.URL))
}

// A createAccount service token for a DID this PDS already hosts must not
// re-create the account. Before the fix, the handler skipped the insert,
// overwrote the repo head with an empty genesis commit under a fresh key,
// and returned a full session for the existing account.
func TestCreateAccountRefusesExistingDid(t *testing.T) {
	for name, handle := range map[string]string{
		"same handle":  "victim.pds.test",
		"other handle": "fresh.pds.test",
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestServer(t)
			ctx := context.Background()
			victim := s.createTestAccount(t, "victim.pds.test")
			seedLocalIdentity(t, s, victim)

			root, rev, err := s.initializeGenesisRepo(ctx, victim.Did, victim.SigningKey)
			if err != nil {
				t.Fatal(err)
			}

			// A valid token, signed with the account's own key, as this PDS
			// would mint it in getServiceAuth.
			tok := mintServiceAuthToken(t, victim.SigningKey, victim.Did, s.config.Did, "com.atproto.server.createAccount", time.Now().Add(time.Minute))
			body, _ := json.Marshal(map[string]string{
				"did":      victim.Did,
				"handle":   handle,
				"email":    "attacker@test.invalid",
				"password": "attacker-password",
			})
			c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.createAccount", string(body), map[string]string{"authorization": "Bearer " + tok})
			if err := s.handleCreateAccount(c); err != nil {
				t.Fatalf("handleCreateAccount: %v", err)
			}
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
			}
			var out map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out["error"] != "AlreadyExists" {
				t.Fatalf("expected AlreadyExists, got %s", rec.Body.String())
			}

			after, err := s.getRepoActorByDid(ctx, victim.Did)
			if err != nil {
				t.Fatal(err)
			}
			if after.Rev != rev || string(after.Root) != string(root.Bytes()) {
				t.Fatalf("repo head changed: %s -> %s", rev, after.Rev)
			}
			if after.Email != victim.Email || after.Handle != victim.Handle {
				t.Fatalf("account changed: email %q handle %q", after.Email, after.Handle)
			}
			var sessions int64
			if err := s.db.Client().Model(&models.Session{}).Where("did = ?", victim.Did).Count(&sessions).Error; err != nil {
				t.Fatal(err)
			}
			if sessions != 0 {
				t.Fatalf("issued %d sessions for the existing account", sessions)
			}
		})
	}
}

// This PDS must not mint a createAccount token addressed to itself: the DID
// it would vouch for is already hosted here.
func TestGetServiceAuthRefusesSelfCreateAccount(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	repo, err := s.getRepoActorByDid(context.Background(), acct.Did)
	if err != nil {
		t.Fatal(err)
	}

	call := func(kind any, scopes []string, aud, lxm string) int {
		t.Helper()
		q := url.Values{"aud": {aud}, "lxm": {lxm}}
		c, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.server.getServiceAuth?"+q.Encode(), "", nil)
		c.Set("repo", repo)
		c.Set("did", acct.Did)
		c.Set("credentialKind", kind)
		if scopes != nil {
			c.Set("scopes", scopes)
		}
		if err := s.authorizeEndpoint(c, s.handleServerGetServiceAuth); err != nil {
			c.Echo().HTTPErrorHandler = xrpc.ErrorHandler
			c.Error(err)
		}
		return rec.Code
	}

	generic := []string{"atproto", "transition:generic"}
	for _, tc := range []struct {
		name   string
		kind   any
		scopes []string
		aud    string
		lxm    string
		want   int
	}{
		{"oauth self createAccount", credentialOAuth, generic, s.config.Did, "com.atproto.server.createAccount", 400},
		{"oauth self createAccount with fragment", credentialOAuth, generic, s.config.Did + "#atproto_pds", "com.atproto.server.createAccount", 400},
		{"legacy self createAccount", credentialLegacyAccess, nil, s.config.Did, "com.atproto.server.createAccount", 400},
		// Controls: migrating away and other self-addressed methods still work.
		{"legacy createAccount for another pds", credentialLegacyAccess, nil, "did:web:other-pds.test", "com.atproto.server.createAccount", 200},
		{"oauth createAccount for another pds", credentialOAuth, generic, "did:web:other-pds.test", "com.atproto.server.createAccount", 200},
		{"oauth self uploadBlob", credentialOAuth, generic, s.config.Did, "com.atproto.repo.uploadBlob", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := call(tc.kind, tc.scopes, tc.aud, tc.lxm); got != tc.want {
				t.Fatalf("expected %d, got %d", tc.want, got)
			}
		})
	}
}
