package server

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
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

// TestDeleteAccountRemovesOauthGrants: deleteAccount must remove the
// account's OAuth tokens, their refresh-token replay history and its
// authorization requests. They are checked against session_version, which
// restarts at 0 if the DID is recreated, so leftovers would work again.
func TestDeleteAccountRemovesOauthGrants(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	gone := s.createTestAccount(t, "gone.test")
	kept := s.createTestAccount(t, "kept.test")

	for _, a := range []*testAccount{gone, kept} {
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
	if n := countWhere(t, s, "space_syncer_notification_retries", "space <> ?", goneSpace); n != 1 {
		t.Errorf("other account's syncer retry: %d rows, want 1", n)
	}
}
