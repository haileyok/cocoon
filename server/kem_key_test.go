package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/plc"
	"github.com/haileyok/cocoon/space"
)

// #atproto_kem keys (the reference's createAccount.ts,
// getRecommendedDidCredentials.ts and submitPlcOperation.ts at
// bluesky-social/atproto @atproto/pds@0.6.0, with cases from
// plc-operations.test.ts). The spaces migration's tests are in
// spaces_migration_test.go.

func kemDidKeyOf(t *testing.T, s *Server, did string) string {
	t.Helper()
	repo := mustRepoActor(t, s, did)
	k, err := accountKemDIDKey(repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKemKeyAtAccountCreation(t *testing.T) {
	t.Parallel()
	s := newTestServer(t)
	p := newPlcTestServer(t)
	s.attachPlcClient(t, p)

	acct, code, body := createAccountWithRecoveryKey(t, s, map[string]any{
		"handle":   "kem.pds.test",
		"email":    "kem@test.invalid",
		"password": "correct-horse-battery-staple",
	})
	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", code, body)
	}
	kem := kemDidKeyOf(t, s, acct.Did)
	if kem == "" {
		t.Fatal("account has no kem key")
	}
	pub, err := atcrypto.ParsePublicDIDKey(kem)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pub.(*atcrypto.PublicKeyP256); !ok {
		t.Fatalf("kem key is not P-256: %s", kem)
	}
	if len(p.ops) != 1 || p.ops[0].VerificationMethods["atproto_kem"] != kem {
		t.Fatalf("genesis op does not publish the kem key: %+v", p.ops)
	}
	if p.ops[0].VerificationMethods["atproto"] == kem {
		t.Fatal("kem key reuses the signing key")
	}
}

func TestKemKeyRecommendedDidCredentials(t *testing.T) {
	t.Parallel()
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	p := newPlcTestServer(t)
	s.attachPlcClient(t, p)

	c, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.identity.getRecommendedDidCredentials", "", nil)
	c.Set("repo", mustRepoActor(t, s, acct.Did))
	if err := s.handleGetRecommendedDidCredentials(c); err != nil {
		t.Fatal(err)
	}
	var creds plc.DidCredentials
	if err := json.Unmarshal(rec.Body.Bytes(), &creds); err != nil {
		t.Fatal(err)
	}
	if want := kemDidKeyOf(t, s, acct.Did); want == "" || creds.VerificationMethods["atproto_kem"] != want {
		t.Fatalf("recommended %v, want atproto_kem %s", creds.VerificationMethods, want)
	}

	// An account without a KEM key yet gets none recommended.
	if err := s.db.Exec(context.Background(), "UPDATE repos SET kem_key = NULL WHERE did = ?", nil, acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	c, rec = newRequestContext(http.MethodGet, "/xrpc/com.atproto.identity.getRecommendedDidCredentials", "", nil)
	c.Set("repo", mustRepoActor(t, s, acct.Did))
	if err := s.handleGetRecommendedDidCredentials(c); err != nil {
		t.Fatal(err)
	}
	creds = plc.DidCredentials{}
	_ = json.Unmarshal(rec.Body.Bytes(), &creds)
	if _, ok := creds.VerificationMethods["atproto_kem"]; ok {
		t.Fatalf("recommended a kem key the account does not have: %v", creds.VerificationMethods)
	}
}

func TestSubmitPlcOpChecksKemKey(t *testing.T) {
	t.Parallel()
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	p := newPlcTestServer(t)
	s.attachPlcClient(t, p)
	required := s.requiredCreds(t, acct)

	op := func(methods map[string]string) plc.Operation {
		return plc.Operation{
			Type:                "plc_operation",
			VerificationMethods: methods,
			RotationKeys:        required.RotationKeys,
			AlsoKnownAs:         required.AlsoKnownAs,
			Services:            required.Services,
			Sig:                 "test-sig",
		}
	}
	other, _ := atcrypto.GeneratePrivateKeyP256()
	otherPub, _ := other.PublicKey()
	signing := required.VerificationMethods["atproto"]
	ours := required.VerificationMethods["atproto_kem"]
	expectRefused := func(name string, methods map[string]string, msg string) {
		t.Helper()
		code, body := callSubmitPlcOp(t, s, acct, op(methods))
		var res map[string]string
		_ = json.Unmarshal([]byte(body), &res)
		if code != http.StatusBadRequest || res["error"] != "IncorrectKemKey" || res["message"] != msg {
			t.Fatalf("%s: got %d %s", name, code, body)
		}
	}
	expectAccepted := func(name string, methods map[string]string) {
		t.Helper()
		if code, body := callSubmitPlcOp(t, s, acct, op(methods)); code != http.StatusOK {
			t.Fatalf("%s: got %d %s", name, code, body)
		}
	}
	setDoc := func(methods map[string]string) {
		p.log = identity.DidAuditLog{{Did: acct.Did, Operation: identity.DidLogEntry{VerificationMethods: methods}}}
	}

	// Until the spaces migration is complete, an operation may omit the key,
	// as tools that build their own operation do, unless the document lists
	// ours now.
	setDoc(map[string]string{"atproto": signing})
	expectAccepted("missing, unpublished", map[string]string{"atproto": signing})
	setDoc(map[string]string{"atproto": signing, "atproto_kem": ours})
	expectRefused("missing, published", map[string]string{"atproto": signing}, "Operation would remove the KEM key")
	expectRefused("other", map[string]string{"atproto": signing, "atproto_kem": otherPub.DIDKey()}, "Incorrect KEM key")

	// Once complete, every key is published, so an operation must keep it.
	s.config.SpacesMigration.State = spacesMigrationComplete
	setDoc(map[string]string{"atproto": signing})
	expectRefused("missing, complete", map[string]string{"atproto": signing}, "Operation would remove the KEM key")
	expectRefused("other, complete", map[string]string{"atproto": signing, "atproto_kem": otherPub.DIDKey()}, "Incorrect KEM key")
	if code, body := callSubmitPlcOp(t, s, acct, op(required.VerificationMethods)); code != http.StatusOK {
		t.Fatalf("matching kem key: got %d %s", code, body)
	}
}

// The November protocol derives a space commit's MAC secret from the account's
// #atproto_kem key: the caller encapsulates to the key and the PDS decapsulates
// with it, so an account without one can have none of its space commits MACed.
// This case is not from kem-key-backfill.test.ts, which predates the accepting
// host's MACs; it pins the key's place in the new API.
func TestKemKeyForSpaceMacs(t *testing.T) {
	n := newSpaceNet(t)
	pds := n.newPDS()
	alice := pds.createActor("alice")
	spaceURI := createSpace(t, alice, spaceOpts{})
	mustOK(t, doWrite(alice, spaceURI, writeOpts{rkey: "mac"}))

	enc, err := space.Encapsulate(kemDidKeyOf(t, pds.s, alice.did))
	if err != nil {
		t.Fatal(err)
	}
	macHeaders := func() map[string]string {
		h := alice.auth()
		h[space.HeaderAcceptSignature] = space.FormatMacRequest(space.CommitMacProfile, enc.KeyShare)
		return h
	}
	res := mustOK(t, pds.get("com.atproto.space.getLatestCommit", map[string]string{"space": spaceURI, "repo": alice.did}, macHeaders()))
	if res.header.Get(space.HeaderCommit) == "" {
		t.Fatalf("no commit MAC in the response: %v", res.header)
	}
	var out struct {
		Commit space.Commit `json:"commit"`
	}
	if err := json.Unmarshal(res.raw, &out); err != nil {
		t.Fatal(err)
	}
	if err := space.VerifyCommit(out.Commit, space.VerifyCommitParams{
		Space: spaceURI, Repo: alice.did,
		VerifyMacParams: space.VerifyMacParams{Encapsulation: *enc, Headers: res.header},
	}); err != nil {
		t.Fatalf("the commit MAC does not verify against the account's KEM key: %v", err)
	}

	// The same request without a KEM key answers no MAC: there is nothing to
	// decapsulate to.
	if err := pds.s.db.Exec(context.Background(), "UPDATE repos SET kem_key = NULL WHERE did = ?", nil, alice.did).Error; err != nil {
		t.Fatal(err)
	}
	res = pds.get("com.atproto.space.getLatestCommit", map[string]string{"space": spaceURI, "repo": alice.did}, macHeaders())
	if res.status != http.StatusInternalServerError {
		t.Fatalf("want 500 without a KEM key, got %d: %s", res.status, res.raw)
	}
	if res.header.Get(space.HeaderCommit) != "" {
		t.Fatal("a MAC was answered for an account without a KEM key")
	}
}
