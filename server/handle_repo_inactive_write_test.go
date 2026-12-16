package server

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// TestRecordWritesRefuseInactiveAccounts checks the four record-write methods
// against the reference PDS, whose handlers call
// findAccount({checkTakedown, checkDeactivated}) whatever the credential: a
// deactivated account's write is refused with 401 AccountDeactivated, and a
// takedown outranks deactivation. Nothing is written either way.
func TestRecordWritesRefuseInactiveAccounts(t *testing.T) {
	type handler struct {
		nsid string
		call func(*Server, echo.Context) error
		body func(did string) any
	}
	const collection = "app.bsky.feed.post"
	handlers := []handler{
		{"createRecord", (*Server).handleCreateRecord, func(did string) any {
			return ComAtprotoRepoCreateRecordInput{Repo: did, Collection: collection, Record: postRecord("hi")}
		}},
		{"putRecord", (*Server).handlePutRecord, func(did string) any {
			return ComAtprotoRepoPutRecordInput{Repo: did, Collection: collection, Rkey: "self", Record: postRecord("hi")}
		}},
		{"deleteRecord", (*Server).handleDeleteRecord, func(did string) any {
			return ComAtprotoRepoDeleteRecordInput{Repo: did, Collection: collection, Rkey: "existing"}
		}},
		{"applyWrites", (*Server).handleApplyWrites, func(did string) any {
			return ComAtprotoRepoApplyWritesInput{Repo: did, Writes: []ComAtprotoRepoApplyWritesItem{
				{Type: OpTypeCreate.String(), Collection: collection, Rkey: "new", Value: rmPostRecord("hi")},
			}}
		}},
	}
	credentials := map[string]func(echo.Context){
		"session": func(c echo.Context) { c.Set("credentialKind", credentialLegacyAccess) },
		"oauth": func(c echo.Context) {
			c.Set("credentialKind", credentialOAuth)
			c.Set("scopes", []string{"atproto", "transition:generic"})
		},
	}
	statuses := []struct {
		name      string
		takedown  bool
		code      int
		errorName string
	}{
		{"deactivated", false, 401, "AccountDeactivated"},
		{"deactivated+takendown", true, 400, "AccountTakedown"},
	}
	for _, h := range handlers {
		for credName, setCredential := range credentials {
			for _, status := range statuses {
				t.Run(h.nsid+"/"+credName+"/"+status.name, func(t *testing.T) {
					s := newTestServer(t)
					s.repoman = NewRepoMan(s)
					s.evtman = s.newTestEvtman(t)
					account := s.createTestAccount(t, "inactive.pds.test")
					s.seedGenesisRepo(t, account.Did, account.SigningKey)
					if _, err := s.repoman.applyWrites(t.Context(), mustRepoActor(t, s, account.Did).Repo, []Op{
						{Type: OpTypeCreate, Collection: collection, Rkey: strPtr("existing"), Record: rmPostRecord("existing")},
					}, nil, nil); err != nil {
						t.Fatal(err)
					}
					updates := map[string]any{"deactivated": true}
					if status.takedown {
						updates["takedown_ref"] = "test"
					}
					if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", account.Did).Updates(updates).Error; err != nil {
						t.Fatal(err)
					}
					before := mustRepoActor(t, s, account.Did)

					body, err := json.Marshal(h.body(account.Did))
					if err != nil {
						t.Fatal(err)
					}
					c, w := newRequestContext("POST", "/xrpc/com.atproto.repo."+h.nsid, string(body), nil)
					c.Set("repo", before)
					setCredential(c)
					if err := h.call(s, c); err != nil {
						t.Fatal(err)
					}
					var got map[string]string
					_ = json.Unmarshal(w.Body.Bytes(), &got)
					if w.Code != status.code || got["error"] != status.errorName {
						t.Fatalf("got %d %s, want %d %s", w.Code, w.Body.String(), status.code, status.errorName)
					}
					after := mustRepoActor(t, s, account.Did)
					if !bytes.Equal(after.Root, before.Root) || after.Rev != before.Rev {
						t.Fatal("a refused write changed the repo")
					}
				})
			}
		}
	}
}

// TestUploadBlobAllowedWhileDeactivated pins the reference PDS's uploadBlob,
// which checks takedown but not deactivation: a migrating account uploads its
// blobs before it activates.
func TestUploadBlobAllowedWhileDeactivated(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	account := s.createTestAccount(t, "blobs.pds.test")
	if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", account.Did).Update("deactivated", true).Error; err != nil {
		t.Fatal(err)
	}
	uploadTestBlob(t, s, account, "migrating blob")
}

// TestRecordWritesRecheckDeactivationUnderLock deactivates the account after
// the request was authenticated, just before RepoMan.applyWrites reloads it
// under the write lock. The write is refused rather than staged.
func TestRecordWritesRecheckDeactivationUnderLock(t *testing.T) {
	const collection = "app.bsky.feed.post"
	handlers := []struct {
		nsid string
		call func(*Server, echo.Context) error
		body func(did string) any
	}{
		{"createRecord", (*Server).handleCreateRecord, func(did string) any {
			return ComAtprotoRepoCreateRecordInput{Repo: did, Collection: collection, Record: postRecord("hi")}
		}},
		{"putRecord", (*Server).handlePutRecord, func(did string) any {
			return ComAtprotoRepoPutRecordInput{Repo: did, Collection: collection, Rkey: "self", Record: postRecord("hi")}
		}},
		{"deleteRecord", (*Server).handleDeleteRecord, func(did string) any {
			return ComAtprotoRepoDeleteRecordInput{Repo: did, Collection: collection, Rkey: "existing"}
		}},
		{"applyWrites", (*Server).handleApplyWrites, func(did string) any {
			return ComAtprotoRepoApplyWritesInput{Repo: did, Writes: []ComAtprotoRepoApplyWritesItem{
				{Type: OpTypeCreate.String(), Collection: collection, Rkey: "new", Value: rmPostRecord("hi")},
			}}
		}},
	}
	for _, h := range handlers {
		t.Run(h.nsid, func(t *testing.T) {
			s := newTestServer(t)
			s.repoman = NewRepoMan(s)
			s.evtman = s.newTestEvtman(t)
			account := s.createTestAccount(t, "racing.pds.test")
			s.seedGenesisRepo(t, account.Did, account.SigningKey)
			if _, err := s.repoman.applyWrites(t.Context(), mustRepoActor(t, s, account.Did).Repo, []Op{
				{Type: OpTypeCreate, Collection: collection, Rkey: strPtr("existing"), Record: rmPostRecord("existing")},
			}, nil, nil); err != nil {
				t.Fatal(err)
			}
			authenticated := mustRepoActor(t, s, account.Did)
			// The first load of the account is RepoMan's, under the lock.
			loads := 0
			if err := s.db.Client().Callback().Row().Before("gorm:row").Register("deactivate-before-reload", func(tx *gorm.DB) {
				if strings.HasPrefix(tx.Statement.SQL.String(), "SELECT r.*, a.* FROM repos r") {
					if loads++; loads == 1 {
						if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", account.Did).Update("deactivated", true).Error; err != nil {
							t.Error(err)
						}
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(h.body(account.Did))
			if err != nil {
				t.Fatal(err)
			}
			c, w := newRequestContext("POST", "/xrpc/com.atproto.repo."+h.nsid, string(body), nil)
			c.Set("repo", authenticated)
			c.Set("credentialKind", credentialLegacyAccess)
			if err := h.call(s, c); err != nil {
				t.Fatal(err)
			}
			if w.Code != 401 || !strings.Contains(w.Body.String(), `"AccountDeactivated"`) {
				t.Fatalf("write deactivated under the lock: %d %s", w.Code, w.Body.String())
			}
			if after := mustRepoActor(t, s, account.Did); !bytes.Equal(after.Root, authenticated.Root) || after.Rev != authenticated.Rev {
				t.Fatal("a refused write changed the repo")
			}
		})
	}
}
