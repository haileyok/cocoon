package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/sessions"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"gorm.io/gorm"
)

// countWhere counts rows of table matching cond.
func countWhere(t *testing.T, s *Server, table, cond string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := s.db.Client().Table(table).Where(cond, args...).Count(&n).Error; err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// TestDeleteAccountRemovesGrants: deleteAccount must remove the account's
// sessions, its OAuth tokens, their refresh-token replay history and its
// authorization requests. They are checked against session_version, which
// restarts at 0 if the DID is recreated, so leftovers would work again.
func TestDeleteAccountRemovesGrants(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	gone := s.createTestAccount(t, "gone.test")
	kept := s.createTestAccount(t, "kept.test")

	for _, a := range []*testAccount{gone, kept} {
		mustCreateSession(t, s, a.Did)
		legacy{s}.signIn(t, a.Did, accessScope, time.Now())
		addAppPassword(t, s, a.Did, "app", false)
		sub := a.Did
		tok := provider.OauthToken{Sub: a.Did, ClientId: "https://client.example", Token: "at-" + a.Did, RefreshToken: "rt-" + a.Did, ExpiresAt: time.Now().Add(time.Hour)}
		if err := s.db.Client().Create(&tok).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Client().Create(&provider.OauthUsedRefreshToken{TokenHash: "used-" + a.Did, OauthTokenID: tok.ID}).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Client().Create(&provider.OauthAuthorizationRequest{RequestId: "req-" + a.Did, Sub: &sub, ClientId: "https://client.example", ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
			t.Fatal(err)
		}
	}

	deleteTestAccount(t, s, gone, http.StatusOK)

	for _, c := range []struct {
		table, cond string
	}{
		{"sessions", "did = ?"},
		{"session_refresh_tokens", "did = ?"},
		{"tokens", "did = ?"},
		{"refresh_tokens", "did = ?"},
		{"app_passwords", "did = ?"},
		{"oauth_tokens", "sub = ?"},
		{"oauth_authorization_requests", "sub = ?"},
		{"oauth_used_refresh_tokens", "token_hash = 'used-' || ?"},
	} {
		if n := countWhere(t, s, c.table, c.cond, gone.Did); n != 0 {
			t.Errorf("%s: %d rows of the deleted account remain", c.table, n)
		}
		if n := countWhere(t, s, c.table, c.cond, kept.Did); n != 1 {
			t.Errorf("%s: other account has %d rows, want 1", c.table, n)
		}
	}
}

// TestDeleteAccountPrunesEvents: after deleteAccount, replay from before the
// account's events carries only its #account deleted event, as in the
// reference's sequenceAccountDeletion, while other accounts' events stay.
func TestDeleteAccountPrunesEvents(t *testing.T) {
	ctx := context.Background()
	s, did := newApplyWritesServer(t)
	other := s.createTestAccount(t, "other.pds.test")
	s.seedGenesisRepo(t, other.Did, other.SigningKey)

	for i, d := range []string{did, other.Did} {
		urepo, err := s.getRepoActorByDid(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		rec := postRecord(fmt.Sprintf("secret %d", i))
		if _, err := s.repoman.applyWrites(ctx, urepo.Repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: &rec}}, nil, nil); err != nil {
			t.Fatalf("applyWrites: %v", err)
		}
	}
	if types := eventTypesFor(t, s, did); !contains(types, "commit") {
		t.Fatalf("setup: no commit event for the account: %v", types)
	}

	deleteTestAccount(t, s, &testAccount{Did: did, Password: "correct-horse-battery-staple"}, http.StatusOK)

	var replayed []*firehose.Event
	if err := s.evtpersister.Playback(ctx, 0, func(e *firehose.Event) error {
		replayed = append(replayed, e)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var mine []string
	otherCommit := false
	for _, e := range replayed {
		typ, d, _, err := e.MarshalStored()
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case d == did && e.RepoAccount != nil && e.RepoAccount.Status.ValOr("") == "deleted":
			mine = append(mine, "account:deleted")
		case d == did:
			mine = append(mine, typ)
		case d == other.Did && e.RepoCommit != nil:
			otherCommit = true
		}
	}
	if len(mine) != 1 || mine[0] != "account:deleted" {
		t.Fatalf("replay for the deleted account = %v, want only its #account deleted event", mine)
	}
	if !otherCommit {
		t.Fatal("another account's commit was pruned")
	}
}

// TestDeleteAccountRemovesSpaceData: deleteAccount must remove the account's
// space data (the reference destroys the account's whole store, space tables
// included), but not rows in another account's spaces that name it, nor the
// global revoked_space_credentials and space_used_jtis.
func TestDeleteAccountRemovesSpaceData(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	gone := s.createTestAccount(t, "gone.test")
	kept := s.createTestAccount(t, "kept.test")
	db := s.db.Client()

	seed := func(owner, peer string) {
		t.Helper()
		sp := "at:space/" + owner + "/com.example.space/self"
		rev := "3laaaaaaaaaa2"
		for _, row := range []any{
			&models.Space{Did: owner, Uri: sp, Authority: owner, Type: "com.example.space", CreatedAt: "now"},
			&models.SpacePolicy{Did: owner, Uri: sp, PolicyJson: "{}"},
			&models.MemberspaceMember{Did: owner, Space: sp, MemberDid: peer, Read: true},
			&models.SpaceRecord{Uri: sp + "/" + owner + "/r", Did: owner, Space: sp, Collection: "com.example.post", Rkey: "r", Cid: "c", Value: []byte("private"), RepoRev: rev, IndexedAt: "now"},
			&models.SpaceRecordBlob{Did: owner, BlobCid: "blob-" + owner, RecordUri: sp + "/" + owner + "/r"},
			&models.SpaceRepo{Did: owner, Space: sp, Rev: &rev},
			&models.SpaceRecordOplog{Did: owner, Space: sp, Rev: rev, Action: "create", Uri: sp + "/r", Collection: "com.example.post", Rkey: "r"},
			&models.SpaceWriter{Did: owner, Space: sp, WriterDid: peer, RepoRev: rev, SpaceRev: rev, Data: []byte("h")},
			&models.SpaceNotifyRegistration{Did: owner, Space: sp, Endpoint: "https://syncer.example", Token: "t", ExpiresAt: "later"},
			&models.SpaceNotificationRetry{Repo: owner, Space: "at:space/" + peer + "/com.example.space/self", RepoRev: rev, Data: []byte("h")},
			&models.SpaceSyncerNotificationRetry{Space: sp, Endpoint: "https://syncer.example", Token: "t", NoticeJson: "{}"},
			&models.SpacesMigration{Did: owner},
			&models.ReservedKemKey{KeyDid: "did:key:kem-" + owner, Did: &owner, PrivateKey: []byte("k"), CreatedAt: time.Now()},
			&models.RevokedSpaceCredential{Space: sp, Jti: "jti", ExpiresAt: "later"},
			&models.SpaceUsedJti{Namespace: sp, Jti: "jti"},
		} {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("seed %T: %v", row, err)
			}
		}
	}
	seed(gone.Did, kept.Did)
	seed(kept.Did, gone.Did)
	// Syncer retries for spaces whose authority only resembles the deleted
	// account: a DID it is a prefix of, and the same DID in another case.
	for _, authority := range []string{gone.Did + "d", strings.ToUpper(gone.Did)} {
		if err := db.Create(&models.SpaceSyncerNotificationRetry{Space: "at:space/" + authority + "/com.example.space/self", Endpoint: "https://syncer.example", Token: "t", NoticeJson: "{}"}).Error; err != nil {
			t.Fatal(err)
		}
	}

	deleteTestAccount(t, s, gone, http.StatusOK)

	goneSpace := "at:space/" + gone.Did + "/com.example.space/self"
	for _, c := range []struct {
		table, cond string
		want        int64
	}{
		{"spaces", "did = ?", 0},
		{"space_policies", "did = ?", 0},
		{"memberspace_members", "did = ?", 0},
		{"space_records", "did = ?", 0},
		{"space_record_blobs", "did = ?", 0},
		{"space_repos", "did = ?", 0},
		{"space_record_oplogs", "did = ?", 0},
		{"space_writers", "did = ?", 0},
		{"space_notify_registrations", "did = ?", 0},
		{"space_notification_retries", "repo = ?", 0},
		{"space_syncer_notification_retries", "space = 'at:space/' || ? || '/com.example.space/self'", 0},
		{"spaces_migrations", "did = ?", 0},
		{"reserved_kem_keys", "did = ?", 0},
		// Rows in the other account's space that name the deleted one.
		{"memberspace_members", "member_did = ?", 1},
		{"space_writers", "writer_did = ?", 1},
		// Global in the reference too.
		{"revoked_space_credentials", "space = 'at:space/' || ? || '/com.example.space/self'", 1},
		{"space_used_jtis", "namespace = 'at:space/' || ? || '/com.example.space/self'", 1},
	} {
		if n := countWhere(t, s, c.table, c.cond, gone.Did); n != c.want {
			t.Errorf("%s where %s: %d rows, want %d", c.table, c.cond, n, c.want)
		}
	}
	for _, table := range []string{"spaces", "space_policies", "space_records", "space_record_blobs", "space_repos", "space_record_oplogs", "space_notify_registrations", "spaces_migrations"} {
		if n := countWhere(t, s, table, "did = ?", kept.Did); n != 1 {
			t.Errorf("%s: other account has %d rows, want 1", table, n)
		}
	}
	if n := countWhere(t, s, "reserved_kem_keys", "did = ?", kept.Did); n != 1 {
		t.Errorf("reserved_kem_keys: other account has %d rows, want 1", n)
	}
	// The other account's, the prefix sibling's and the other-case one's.
	if n := countWhere(t, s, "space_syncer_notification_retries", "space <> ?", goneSpace); n != 3 {
		t.Errorf("other syncer retries: %d rows, want 3", n)
	}

	// A DID may contain % and _, which must not act as wildcards.
	wild := "did:web:a_b%c.example"
	for _, authority := range []string{wild, "did:web:aXbYYc.example"} {
		if err := db.Create(&models.SpaceSyncerNotificationRetry{Space: "at:space/" + authority + "/com.example.space/self", Endpoint: "https://syncer.example", Token: "t", NoticeJson: "{}"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Transaction(func(tx *gorm.DB) error { return s.deleteAccountSpaces(tx, wild) }); err != nil {
		t.Fatal(err)
	}
	for authority, want := range map[string]int64{wild: 0, "did:web:aXbYYc.example": 1} {
		if n := countWhere(t, s, "space_syncer_notification_retries", "space = ?", "at:space/"+authority+"/com.example.space/self"); n != want {
			t.Errorf("wildcard DID: %d retries for %s, want %d", n, authority, want)
		}
	}
}

// createAccountWithDid creates an account for did through createAccount's
// existing-DID path, signing the service auth token with k.
func createAccountWithDid(t *testing.T, s *Server, k *atcrypto.K256PrivateKey, did, handle string) *models.RepoActor {
	t.Helper()
	cache := identity.NewMemCache(10)
	if err := cache.PutDid(handle, did); err != nil {
		t.Fatal(err)
	}
	if err := cache.PutDoc(did, &identity.DidDoc{Id: did, VerificationMethods: []identity.DidDocVerificationMethod{{
		Id: did + "#atproto", Type: "Multikey", Controller: did, PublicKeyMultibase: k.PublicKey().Multibase(),
	}}}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	tok := mintServiceAuthToken(t, k.Bytes(), did, s.config.Did, "com.atproto.server.createAccount", time.Now().Add(time.Minute))
	body := fmt.Sprintf(`{"handle":%q,"email":%q,"password":"correct-horse-battery-staple","did":%q}`, handle, "back@test.invalid", did)
	c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.createAccount", body, map[string]string{"authorization": "Bearer " + tok})
	if err := s.handleCreateAccount(c); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("createAccount: %d %s %v", rec.Code, rec.Body.String(), err)
	}
	return mustRepoActor(t, s, did)
}

// TestRecreatedAccountRejectsOldCookie: a browser cookie issued to an
// account must not sign in to a later account with the same DID (deleted,
// then migrated back). Cookies, like tokens and OAuth grants, are valid only
// at the account's session_version, which used to start at 0 every time.
func TestRecreatedAccountRejectsOldCookie(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.attachPlcClient(t, newPlcTestServer(t))
	k, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	const did = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"

	first := createAccountWithDid(t, s, k, did, "back.pds.test")
	versioned := sessions.NewSession(nil, "versioned")
	setSessionDids(versioned, []string{did})
	versioned.Values["version:"+did] = first.SessionVersion
	legacy := sessions.NewSession(nil, "legacy")
	setSessionDids(legacy, []string{did})
	if accounts, _, err := s.getSessionAccountActors(context.Background(), versioned); err != nil || len(accounts) != 1 {
		t.Fatalf("setup: cookie not valid for its own account: %d %v", len(accounts), err)
	}

	deleteTestAccount(t, s, &testAccount{Did: did, Password: "correct-horse-battery-staple"}, http.StatusOK)
	second := createAccountWithDid(t, s, k, did, "back.pds.test")
	if second.SessionVersion == first.SessionVersion {
		t.Errorf("recreated account reused session_version %d", first.SessionVersion)
	}

	for name, sess := range map[string]*sessions.Session{"versioned": versioned, "legacy": legacy} {
		accounts, _, err := s.getSessionAccountActors(context.Background(), sess)
		if err != nil {
			t.Fatal(err)
		}
		if len(accounts) != 0 {
			t.Errorf("%s cookie from the deleted account signs in to the recreated one", name)
		}
	}
}

// TestDeleteAccountKeepsNewestEvent: if the deleted account owns the newest
// event and the process dies (or persisting fails) before the #account
// deleted event is written, the persister must still resume from the same
// seq. Deleting the newest row would make it reuse seqs relays have seen,
// or restart from the clock on an emptied table.
func TestDeleteAccountKeepsNewestEvent(t *testing.T) {
	ctx := context.Background()
	s, did := newApplyWritesServer(t)
	urepo, err := s.getRepoActorByDid(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		rec := postRecord(fmt.Sprintf("post %d", i))
		if _, err := s.repoman.applyWrites(ctx, urepo.Repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: &rec}}, nil, nil); err != nil {
			t.Fatalf("applyWrites: %v", err)
		}
		if urepo, err = s.getRepoActorByDid(ctx, did); err != nil {
			t.Fatal(err)
		}
	}
	var before []int64
	if err := s.db.Client().Raw("SELECT seq FROM event_records ORDER BY seq").Scan(&before).Error; err != nil || len(before) != 2 {
		t.Fatalf("setup: seqs %v, %v", before, err)
	}

	// The deletion transaction commits; the deletion event is never written.
	if err := s.db.Client().Transaction(func(tx *gorm.DB) error { return s.deleteAccountState(tx, did) }); err != nil {
		t.Fatal(err)
	}

	var after []int64
	if err := s.db.Client().Raw("SELECT seq FROM event_records ORDER BY seq").Scan(&after).Error; err != nil {
		t.Fatal(err)
	}
	if len(after) != 1 || after[0] != before[1] {
		t.Fatalf("event seqs after deletion = %v, want only the newest %d", after, before[1])
	}
	restarted, err := NewDbPersister(s.db.Client(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.Seq != before[1] {
		t.Fatalf("restarted persister resumes at %d, want %d", restarted.Seq, before[1])
	}
}

// TestDeleteAccountLastWriterEventsPruned: on a quiet PDS a user posts and
// then deletes their account, so their commit is the newest event when the
// deletion transaction runs and survives its prune. Once the #account
// deleted event is stored, replay must carry only that event. If storing it
// fails, the commit must stay as the high-water mark.
func TestDeleteAccountLastWriterEventsPruned(t *testing.T) {
	for _, persistFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "persisted", true: "persist-fails"}[persistFails], func(t *testing.T) {
			ctx := context.Background()
			s, did := newApplyWritesServer(t)
			urepo, err := s.getRepoActorByDid(ctx, did)
			if err != nil {
				t.Fatal(err)
			}
			rec := postRecord("last words")
			if _, err := s.repoman.applyWrites(ctx, urepo.Repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: &rec}}, nil, nil); err != nil {
				t.Fatalf("applyWrites: %v", err)
			}
			if persistFails {
				if err := s.db.Client().Exec(`CREATE TRIGGER fail_event BEFORE INSERT ON event_records BEGIN SELECT RAISE(ABORT, 'test failure'); END`).Error; err != nil {
					t.Fatal(err)
				}
			}

			deleteTestAccount(t, s, &testAccount{Did: did, Password: "correct-horse-battery-staple"}, http.StatusOK)

			var types []string
			if err := s.evtpersister.Playback(ctx, 0, func(e *firehose.Event) error {
				typ, d, _, err := e.MarshalStored()
				if err != nil {
					return err
				}
				if d == did {
					types = append(types, typ)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			want := "[account]"
			if persistFails {
				want = "[commit]"
			}
			if got := fmt.Sprint(types); got != want {
				t.Fatalf("replay for the deleted account = %s, want %s", got, want)
			}
		})
	}
}

// TestDeleteAccountMissingSpaceTable: the space migration is not fatal at
// startup and can leave a table uncreated (memberspace_members is skipped
// while a legacy conversion fails). deleteAccount must still succeed, and
// still clear the space tables that do exist.
func TestDeleteAccountMissingSpaceTable(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	a := s.createTestAccount(t, "gone.test")
	if err := s.db.Client().Create(&models.Space{Did: a.Did, Uri: "at:space/" + a.Did + "/com.example.space/self", Authority: a.Did, Type: "com.example.space", CreatedAt: "now"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Migrator().DropTable(&models.MemberspaceMember{}); err != nil {
		t.Fatal(err)
	}

	deleteTestAccount(t, s, a, http.StatusOK)

	if n := countWhere(t, s, "spaces", "did = ?", a.Did); n != 0 {
		t.Fatalf("spaces: %d rows of the deleted account remain", n)
	}
	if n := countWhere(t, s, "repos", "did = ?", a.Did); n != 0 {
		t.Fatal("account not deleted")
	}
}
