package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/sessions"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/gt"
	"github.com/labstack/echo/v4"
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

// TestDeleteAccountKeepsNoOauthSession: the used refresh tokens are deleted after
// the account. If that fails, the account and its sessions are gone all the same,
// and the hourly cleanup removes what is left.
func TestDeleteAccountKeepsNoOauthSession(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	gone := s.createTestAccount(t, "gone.test")
	kept := s.createTestAccount(t, "kept.test")
	const used = 25
	for _, a := range []*testAccount{gone, kept} {
		for i := range 2 {
			key := fmt.Sprint(a.Did, "-", i)
			tok := insertOauthToken(t, s, provider.OauthToken{Sub: a.Did, ClientId: "https://client.example", Token: "at-" + key, RefreshToken: "rt-" + key, ExpiresAt: time.Now().Add(time.Hour)})
			for j := range used {
				if err := s.db.Client().Create(&provider.OauthUsedRefreshToken{TokenHash: fmt.Sprint(key, "-", j), OauthTokenID: tok.ID}).Error; err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	left := func(did string) [2]int64 {
		return [2]int64{countWhere(t, s, "oauth_tokens", "sub = ?", did), countWhere(t, s, "oauth_used_refresh_tokens", "token_hash LIKE ? || '-%'", did)}
	}
	if err := s.db.Client().Exec("CREATE TRIGGER stop BEFORE DELETE ON oauth_used_refresh_tokens BEGIN SELECT RAISE(ABORT, 'stopped'); END").Error; err != nil {
		t.Fatal(err)
	}
	deleteTestAccount(t, s, gone, http.StatusOK)
	if n := countWhere(t, s, "repos", "did = ?", gone.Did); n != 0 {
		t.Error("the account is still there")
	}
	if n := left(gone.Did); n != [2]int64{0, 2 * used} {
		t.Errorf("%d sessions and used refresh tokens are left, want no session and %d", n, 2*used)
	}

	if err := s.db.Client().Exec("DROP TRIGGER stop").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := s.pruneOauthTokens(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if n := left(gone.Did); n != [2]int64{} {
		t.Errorf("%d sessions and used refresh tokens are left after the cleanup, want none", n)
	}
	if n := left(kept.Did); n != [2]int64{2, 2 * used} {
		t.Errorf("the other account has %d sessions and used refresh tokens, want 2 and %d", n, 2*used)
	}

	// Without the failure nothing waits for the cleanup.
	deleteTestAccount(t, s, kept, http.StatusOK)
	if n := left(kept.Did); n != [2]int64{} {
		t.Errorf("%d sessions and used refresh tokens are left, want none", n)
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

// TestDeleteAccountEventsAreWhole: on a quiet PDS a user posts and then deletes
// their account, so their commit is the newest event. Replay must then carry
// only the #account event, whose seq follows the ones relays have seen, also
// after a restart. If the event can't be stored, nothing is deleted.
func TestDeleteAccountEventsAreWhole(t *testing.T) {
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
			newest := s.evtpersister.Seq
			want, code := "[account]", http.StatusOK
			if persistFails {
				want, code = "[commit]", http.StatusInternalServerError
				if err := s.db.Client().Exec(`CREATE TRIGGER fail_event BEFORE INSERT ON event_records BEGIN SELECT RAISE(ABORT, 'test failure'); END`).Error; err != nil {
					t.Fatal(err)
				}
			}

			deleteTestAccount(t, s, &testAccount{Did: did, Password: "correct-horse-battery-staple"}, code)

			if got := fmt.Sprint(replayedTypesFor(t, s, did)); got != want {
				t.Errorf("replay for the deleted account = %s, want %s", got, want)
			}
			if err := s.removeDeletedEvents(ctx); err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprint(eventTypesFor(t, s, did)); got != want {
				t.Errorf("stored for the deleted account is %s, want %s", got, want)
			}
			if n := countWhere(t, s, "records", "did = ?", did); (n == 1) != persistFails {
				t.Errorf("%d records are left", n)
			}
			restarted, err := NewDbPersister(s.db.Client(), time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if restarted.Seq < newest || !persistFails && restarted.Seq != newest+1 {
				t.Errorf("a restarted persister resumes at %d after %d", restarted.Seq, newest)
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

// TestInterruptedDeletionIsFinished: if the server stops once an account is
// gone and before its repo and blobs are, they are removed later, and not
// after the DID has come back with a new repo.
func TestInterruptedDeletionIsFinished(t *testing.T) {
	batch := accountDeletionBatch
	accountDeletionBatch = 2
	t.Cleanup(func() { accountDeletionBatch = batch })
	ctx := context.Background()
	left := []string{
		"blocks", "records", "public_blob_refs", "public_blob_indices", "blobs", "takedowns", "account_deletions",
		"space_records", "space_record_blobs", "space_record_oplogs", "memberspace_members", "space_writers",
	}
	eachBackend(t, func(t *testing.T, backend string) {
		next := signupDBs(t, backend)
		for _, returns := range []bool{false, true} {
			t.Run(map[bool]string{false: "gone", true: "returns"}[returns], func(t *testing.T) {
				w := newSignupWorld(t, next(), "brought")
				defer w.stopRelay()
				did, failure := w.signUp(ctx, nil)
				if failure != "" {
					t.Fatal(failure)
				}
				// More rows than one batch removes, for it and for another.
				const other = "did:plc:otheraccountotheraccount"
				for _, owner := range []string{did, other} {
					for i := range 5 {
						key := fmt.Sprint(i)
						blob := models.Blob{Did: owner, Cid: []byte("blob " + key), CreatedAt: "now", Storage: "sqlite"}
						for _, row := range []any{
							&models.Block{Did: owner, Cid: []byte("block " + key), Rev: "1", Value: []byte("x")},
							&models.Record{Did: owner, Nsid: "a.b.c", Rkey: key},
							&models.PublicBlobRef{Did: owner, Nsid: "a.b.c", Rkey: key, BlobCid: key},
							&blob,
							&models.Takedown{Did: owner, Subject: key},
							&models.SpaceRecord{Uri: owner + key, Did: owner, Space: "s", Collection: "a.b.c", Rkey: key, Value: []byte("x")},
							&models.SpaceRecordBlob{Did: owner, BlobCid: "same", RecordUri: owner + key},
							&models.SpaceRecordOplog{Did: owner, Space: "s", Rev: "1", Idx: i, Uri: owner + key},
							&models.MemberspaceMember{Did: owner, Space: "s", MemberDid: key},
							&models.SpaceWriter{Did: owner, Space: "s", WriterDid: key, Data: []byte("x")},
						} {
							if err := w.s.db.Create(ctx, row, nil).Error; err != nil {
								t.Fatal(err)
							}
						}
						for idx := range 3 {
							if err := w.s.db.Client().Exec("INSERT INTO blob_parts (blob_id, idx, data) VALUES (?, ?, ?)", blob.ID, idx, []byte("x")).Error; err != nil {
								t.Fatal(err)
							}
						}
					}
				}

				// An older version, after a rollback, doesn't know of unfinished
				// deletions and can create the account again. The clean-up must
				// not touch what is stored, and must not try again for ever. Only the
				// old account's events are left to remove.
				if err := w.s.db.Create(ctx, &models.AccountDeletion{Did: did}, nil).Error; err != nil {
					t.Fatal(err)
				}
				blocks := countWhere(t, w.s, "blocks", "did = ?", did)
				if err := w.s.finishAccountDeletions(ctx); err != nil || countWhere(t, w.s, "blocks", "did = ?", did) != blocks || countWhere(t, w.s, "account_deletions", "NOT events_only AND did = ?", did) != 0 {
					t.Fatalf("cleaning up after an account that came back: %v", err)
				}
				if err := w.s.removeDeletedEvents(ctx); err != nil || countWhere(t, w.s, "account_deletions", "did = ?", did) != 0 {
					t.Fatalf("removing the events of before an account came back: %v", err)
				}

				for i := range 5 {
					if err := w.s.evtpersister.Persist(ctx, &firehose.Event{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: did, Handle: gt.Some(fmt.Sprint(i, ".test"))}}); err != nil {
						t.Fatal(err)
					}
				}
				if err := w.s.evtpersister.Persist(ctx, &firehose.Event{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: other}}); err != nil {
					t.Fatal(err)
				}

				if err := w.s.unlinkAccount(ctx, did, &models.Repo{}, nil); err != nil {
					t.Fatal(err)
				}
				// One that was on its way must not pass for the deletion.
				if err := w.s.evtpersister.Persist(ctx, &firehose.Event{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: did}}); err != nil {
					t.Fatal(err)
				}
				if n := countWhere(t, w.s, "blocks", "did = ?", did); n < 5 {
					t.Fatalf("setup: %d blocks are left to remove", n)
				}
				if returns {
					w.reserveBroughtKeys()
					if _, failure := w.signUp(ctx, nil); failure != "" {
						t.Fatalf("signing up again: %s", failure)
					}
				}
				if err := w.s.finishAccountDeletions(ctx); err != nil {
					t.Fatal(err)
				}

				// An account that comes back has no more events until it is
				// activated.
				want := []string{firehose.TypeAccount, firehose.TypeIdentity}
				if got := replayedTypesFor(t, w.s, did); !slices.Equal(got, want) {
					t.Errorf("a replay has the account's events %v, want the deletion and what came after it", got)
				}
				if err := w.s.removeDeletedEvents(ctx); err != nil {
					t.Fatal(err)
				}
				if got := eventTypesFor(t, w.s, did); !slices.Equal(got, want) {
					t.Errorf("the account's events are %v, want the deletion and what came after it", got)
				}
				if n := countWhere(t, w.s, "event_records", "did = ?", other); n != 1 {
					t.Errorf("%d events of another account are left, want 1", n)
				}

				for _, table := range left {
					want := int64(0)
					if returns && table == "blocks" {
						want = 2 // the empty repo's commit and tree
					}
					if n := countWhere(t, w.s, table, "did = ?", did); n != want {
						t.Errorf("%s has %d rows of the account, want %d", table, n, want)
					}
					if n := countWhere(t, w.s, table, "did = ?", other); n != 5 && table != "public_blob_indices" && table != "account_deletions" {
						t.Errorf("%s has %d rows of another account, want 5", table, n)
					}
				}
				if n := countWhere(t, w.s, "blob_parts", "1 = 1"); n != 15 {
					t.Errorf("%d blob parts are left, want the other account's 15", n)
				}
			})
		}
	})
}

// TestRemoveDeletedEvents: the events of deleted accounts from before their deletion
// aren't replayed from then on, and go in the background, wherever they are among the
// others. That can stop at any time, and leaves the events of an account that has come
// back since.
func TestRemoveDeletedEvents(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		w, _, _ := signedUp(t, signupDBs(t, backend)())
		defer w.stopRelay()
		s, ctx := w.s, t.Context()
		page, batch := deletedEventsPage, accountDeletionBatch
		deletedEventsPage, accountDeletionBatch = 7, 3
		t.Cleanup(func() { deletedEventsPage, accountDeletionBatch = page, batch })

		const gone, older, stays = "did:plc:goneaccountgoneaccount22", "did:plc:olderversionolderversion", "did:plc:staysaccountstaysaccount"
		store := func(did string, n int) {
			t.Helper()
			for range n {
				if err := s.evtpersister.Persist(ctx, &firehose.Event{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: did}}); err != nil {
					t.Fatal(err)
				}
			}
		}
		check := func(what string, types func(*testing.T, *Server, string) []string, want map[string]string) {
			t.Helper()
			for did, want := range want {
				var got string
				for _, typ := range types(t, s, did) {
					got += typ[:1]
				}
				if got != want {
					t.Errorf("%s of %s are %s, want %s", what, did, got, want)
				}
			}
		}
		for range 4 {
			store(gone, 3)
			store(stays, 2)
			store(older, 1)
		}
		unlink := func(did string) {
			t.Helper()
			if err := s.unlinkAccount(ctx, did, &models.Repo{}, nil); err != nil {
				t.Fatal(err)
			}
		}
		unlink(gone)
		unlink(older)
		// An older version doesn't say from where on the events count.
		if err := s.db.Exec(ctx, "UPDATE account_deletions SET events_before = NULL WHERE did = ?", nil, older).Error; err != nil {
			t.Fatal(err)
		}
		check("the replayed events", replayedTypesFor, map[string]string{gone: "a", stays: "iiiiiiii", older: "iiiia"})
		if err := s.removeDeletedEvents(ctx); err != nil {
			t.Fatal(err)
		}
		check("before the rest is gone, the stored events", eventTypesFor, map[string]string{gone: "iiiiiiiiiiiia", older: "iiiia"})
		if err := s.finishAccountDeletions(ctx); err != nil {
			t.Fatal(err)
		}
		store(gone, 2)
		want := map[string]string{gone: "aii", stays: "iiiiiiii", older: "a"}
		check("the replayed events", replayedTypesFor, want)

		// It stops after its first page, and goes on the next time.
		stopped, stop := context.WithCancel(ctx)
		if err := s.db.Client().Callback().Raw().After("gorm:raw").Register("test:stop", func(tx *gorm.DB) {
			if strings.HasPrefix(tx.Statement.SQL.String(), "DELETE FROM event_records") {
				stop()
			}
		}); err != nil {
			t.Fatal(err)
		}
		// This may be sql.ErrTxDone, if the rollback came first.
		if err := s.removeDeletedEvents(stopped); err == nil || stopped.Err() == nil {
			t.Fatalf("stopped (%v), it returned %v", stopped.Err(), err)
		}
		if err := s.db.Client().Callback().Raw().Remove("test:stop"); err != nil {
			t.Fatal(err)
		}
		if n := countWhere(t, s, "account_deletions", "events_only"); n != 2 {
			t.Fatalf("%d deletions are open after a stop, want 2", n)
		}
		check("after a stop, the replayed events", replayedTypesFor, want)
		if err := s.removeDeletedEvents(ctx); err != nil {
			t.Fatal(err)
		}
		check("the stored events", eventTypesFor, want)
		if n := countWhere(t, s, "account_deletions", "true"); n != 0 {
			t.Errorf("%d deletions are left", n)
		}

		// Deleted once more, after it came back.
		unlink(gone)
		check("the replayed events", replayedTypesFor, map[string]string{gone: "a", stays: "iiiiiiii"})
	})
}

// TestPassesOverTheEventsAreRare: accountDeletionRoutine goes over the events right after
// its start, and then not before deletedEventsRest is over. Until then nobody sees those of
// an account that was deleted meanwhile, and what else is unfinished doesn't wait.
func TestPassesOverTheEventsAreRare(t *testing.T) {
	interval, rest := accountCleanupInterval, deletedEventsRest
	t.Cleanup(func() { accountCleanupInterval, deletedEventsRest = interval, rest })
	accountCleanupInterval = 5 * time.Millisecond
	for name, tt := range map[string]struct {
		rest time.Duration
		left string
	}{"it waits": {rest: 1e6, left: "iiia"}, "it doesn't wait": {left: "a"}} {
		t.Run(name, func(t *testing.T) {
			deletedEventsRest = tt.rest
			w, _, _ := signedUp(t, signupDBs(t, "sqlite")())
			defer w.stopRelay()
			s := w.s
			deleted := func(did string) {
				t.Helper()
				for range 3 {
					if err := s.evtpersister.Persist(t.Context(), &firehose.Event{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: did}}); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.unlinkAccount(t.Context(), did, &models.Repo{}, nil); err != nil {
					t.Fatal(err)
				}
			}
			initials := func(types []string) (got string) {
				for _, typ := range types {
					got += typ[:1]
				}
				return got
			}
			finished := func(did string) {
				t.Helper()
				eventually(t, did+" is finished", func() bool { return countWhere(t, s, "account_deletions", "did = ? AND NOT events_only", did) == 0 })
			}
			deleted("did:plc:first")
			ctx, stop := context.WithCancel(t.Context())
			ended := make(chan struct{})
			go func() { defer close(ended); s.accountDeletionRoutine(ctx) }()
			defer func() { stop(); <-ended }()
			eventually(t, "the first pass", func() bool { return initials(eventTypesFor(t, s, "did:plc:first")) == "a" })

			deleted("did:plc:second")
			for _, did := range []string{"did:plc:second", "did:plc:third", "did:plc:fourth"} { // one round of the routine each
				if did != "did:plc:second" {
					deleted(did)
				}
				finished(did)
			}
			if tt.left == "a" {
				eventually(t, "the next pass", func() bool { return countWhere(t, s, "account_deletions", "true") == 0 })
			}
			for _, did := range []string{"did:plc:second", "did:plc:third"} {
				if got := initials(eventTypesFor(t, s, did)); got != tt.left {
					t.Errorf("the stored events of %s are %s, want %s", did, got, tt.left)
				}
				if got := initials(replayedTypesFor(t, s, did)); got != "a" {
					t.Errorf("the replayed events of %s are %s, want its deletion only", did, got)
				}
			}
		})
	}
}

// TestDropDidIndex: the index that older versions have on the events goes, and
// without it a start has nothing to do.
func TestDropDidIndex(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		w, _, _ := signedUp(t, signupDBs(t, backend)())
		defer w.stopRelay()
		conn := w.s.db.Client()
		has := func() bool { return conn.Migrator().HasIndex(&models.EventRecord{}, "idx_event_records_did") }
		if has() {
			t.Fatal("a new database has the index")
		}
		if err := conn.Exec("CREATE INDEX idx_event_records_did ON event_records (did)").Error; err != nil {
			t.Fatal(err)
		}
		if !has() {
			t.Fatal("setup: no index")
		}
		for range 2 {
			if err := w.s.evtpersister.dropDidIndex(t.Context()); err != nil {
				t.Fatal(err)
			}
			if has() {
				t.Error("the index is still there")
			}
		}
	})
}

// TestEventsOfDeletionsThatAnOlderVersionBegan: an older version doesn't say which events
// of an account that it deletes are past, and lets a DID come back before what was left of
// it is gone. This version can take hours for the rest, and hides those events first.
func TestEventsOfDeletionsThatAnOlderVersionBegan(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		w, large, _ := signedUp(t, signupDBs(t, backend)())
		defer w.stopRelay()
		s, ctx := w.s, context.Background()
		const back, backUnknown = "did:plc:cameback", "did:plc:camebackinolder"
		store := func(did string) {
			t.Helper()
			for range 3 {
				if err := s.evtpersister.Persist(ctx, &firehose.Event{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: did}}); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, did := range []string{large, back, backUnknown} {
			store(did)
			if err := s.unlinkAccount(ctx, did, &models.Repo{}, nil); err != nil {
				t.Fatal(err)
			}
			if did == large {
				continue
			}
			if err := s.db.Create(ctx, &models.Repo{Did: did, CreatedAt: time.Now(), Email: did + "@test.invalid"}, nil).Error; err != nil {
				t.Fatal(err)
			}
			store(did)
		}
		if err := s.db.Exec(ctx, "UPDATE account_deletions SET events_before = NULL WHERE did IN (?, ?)", nil, large, backUnknown).Error; err != nil {
			t.Fatal(err)
		}
		check := func(when string, want map[string]string) {
			t.Helper()
			for did, want := range want {
				got := ""
				for _, typ := range replayedTypesFor(t, s, did) {
					got += typ[:1]
				}
				if got != want {
					t.Errorf("%s, the replayed events of %s are %s, want %s", when, did, got, want)
				}
			}
		}

		// The first statement that removes something fails.
		failed := errors.New("no")
		raw := s.db.Client().Callback().Raw()
		if err := raw.Before("gorm:raw").Register("test:fail", func(tx *gorm.DB) {
			if strings.HasPrefix(tx.Statement.SQL.String(), "DELETE FROM blocks") {
				_ = tx.AddError(failed)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.finishAccountDeletions(ctx); !errors.Is(err, failed) {
			t.Fatalf("setup: the deletions returned %v", err)
		}
		want := map[string]string{large: "a", back: "aiii", backUnknown: "aiii"}
		check("before anything is removed", want)
		if err := raw.Remove("test:fail"); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(s.finishAccountDeletions(ctx), s.removeDeletedEvents(ctx)); err != nil {
			t.Fatal(err)
		}
		check("in the end", want)
		if n := countWhere(t, s, "account_deletions", "true"); n != 0 {
			t.Errorf("%d deletions are left", n)
		}
		if a, b := len(eventTypesFor(t, s, large)), len(eventTypesFor(t, s, back)); a != 1 || b != 4 {
			t.Errorf("%d and %d events are stored, want 1 and 4", a, b)
		}
	})
}

// TestServeHidesEventsOfAnUnfinishedDeletion: the database is as an older version leaves it
// if it stops during a deletion.
func TestServeHidesEventsOfAnUnfinishedDeletion(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	const did = "did:plc:unfinished"
	for range 3 {
		if err := s.evtpersister.Persist(t.Context(), &firehose.Event{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: did}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.unlinkAccount(t.Context(), did, &models.Repo{}, nil); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"DROP TABLE account_deletions",
		"CREATE TABLE account_deletions (did text, created_at datetime, PRIMARY KEY (did))",
		"CREATE INDEX idx_account_deletions_created_at ON account_deletions(created_at)",
		"INSERT INTO account_deletions VALUES ('" + did + "', '2026-12-18 12:00:00+00:00')",
		"CREATE INDEX idx_event_records_did ON event_records (did)",
	} {
		if err := s.db.Exec(t.Context(), q, nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	// Nothing is removed while this looks.
	if err := s.db.Client().Callback().Raw().Before("gorm:raw").Register("test:fail", func(tx *gorm.DB) {
		if strings.HasPrefix(tx.Statement.SQL.String(), "DELETE FROM blocks") {
			_ = tx.AddError(errors.New("not yet"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	s.echo = echo.New()
	s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
	atListen := make(chan []string, 1)
	s.listen = func(ctx context.Context, addr string) (net.Listener, error) {
		atListen <- replayedTypesFor(t, s, did)
		return serveListener(ctx, addr)
	}
	ctx, stop := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx) }()
	select {
	case got := <-atListen:
		if len(got) != 1 || got[0] != firehose.TypeAccount {
			t.Errorf("when the server begins to listen, a replay has %v, want the deletion alone", got)
		}
	case err := <-served:
		t.Fatalf("Serve: %v", err)
	}
	stop()
	if err := <-served; err != nil {
		t.Error(err)
	}
	if n := len(eventTypesFor(t, s, did)); n != 4 {
		t.Errorf("setup: %d events are stored, want all 4", n)
	}
}
