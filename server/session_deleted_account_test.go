package server

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/db"
	"gorm.io/gorm"
)

// Authentication looks an OAuth token up and then its account, and a refresh
// looks the account up and then exchanges its token, in two statements. A
// request whose account is deleted between them is refused as any request
// after the deletion is, not with a server error. (A password session's access
// token and its account are looked up in one.)
func TestAccountDeletedDuringAuthentication(t *testing.T) {
	for _, oauth := range []bool{false, true} {
		t.Run(map[bool]string{false: "refresh", true: "OAuth"}[oauth], func(t *testing.T) {
			pds := newSpaceNet(t).newPDS()
			a := pds.createOAuthActor("alice", "atproto transition:generic")
			repo, err := pds.s.getRepoActorByDid(context.Background(), a.did)
			if err != nil {
				t.Fatal(err)
			}
			sess, err := pds.s.createSession(context.Background(), &repo.Repo)
			if err != nil {
				t.Fatal(err)
			}
			call := func() xres {
				if oauth {
					return a.doOAuth("GET", "com.atproto.server.getSession", nil, nil)
				}
				return pds.net.do("POST", pds.url, "com.atproto.server.refreshSession", nil, nil, map[string]string{"Authorization": "Bearer " + sess.RefreshToken})
			}
			if got := call(); got.status != 200 {
				t.Fatalf("before: %d %s", got.status, got.raw)
			}

			gdb, deleted := pds.s.db.Client(), false
			if err := watched(gdb).Callback().Row().Before("gorm:row").Register("test:delete", func(tx *gorm.DB) {
				if deleted || !strings.Contains(tx.Statement.SQL.String(), "FROM repos r LEFT JOIN actors") {
					return
				}
				deleted = true
				for _, q := range append(slices.Clone(db.EndPasswordSessionsSQL), "DELETE FROM oauth_tokens WHERE sub = ?", "DELETE FROM repos WHERE did = ?", "DELETE FROM actors WHERE did = ?") {
					if err := gdb.Exec(q, a.did).Error; err != nil {
						t.Error(err)
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			during := call()
			if !deleted {
				t.Fatal("the account was not deleted")
			}
			if after := call(); during.status != after.status || string(during.raw) != string(after.raw) {
				t.Errorf("deleted during authentication: %d %s, after it: %d %s", during.status, during.raw, after.status, after.raw)
			}
		})
	}
}
