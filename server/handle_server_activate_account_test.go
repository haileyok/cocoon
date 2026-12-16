package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func TestActivateAccountValidatesDID(t *testing.T) {
	for _, method := range []string{"plc", "web"} {
		for _, scenario := range []string{"valid", "endpoint", "signing", "rotation", "unavailable", "malformed"} {
			t.Run(method+"/"+scenario, func(t *testing.T) {
				s := newTestServer(t)
				persister, err := NewDbPersister(s.db.Client(), time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				s.evtman = firehose.NewEventManager(persister)
				account := s.createTestAccount(t, "activation.pds.test")
				if method == "web" {
					for _, model := range []any{&models.Repo{}, &models.Actor{}} {
						if err := s.db.Client().Model(model).Where("did = ?", account.Did).Update("did", "did:web:identity.test").Error; err != nil {
							t.Fatal(err)
						}
					}
					account.Did = "did:web:identity.test"
				}
				s.seedGenesisRepo(t, account.Did, account.SigningKey)
				if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", account.Did).Update("deactivated", true).Error; err != nil {
					t.Fatal(err)
				}
				attachStatusDID(t, s, account, account.Did, scenario)
				before := mustRepoActor(t, s, account.Did)
				session, err := s.createSession(context.Background(), &before.Repo)
				if err != nil {
					t.Fatal(err)
				}
				c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.activateAccount", "{}", map[string]string{"Authorization": "Bearer " + session.AccessToken})
				handler := s.handleLegacySessionMiddleware(s.handleOauthSessionMiddleware(s.handleServerActivateAccount))
				if err := handler(c); err != nil {
					t.Fatal(err)
				}
				after := mustRepoActor(t, s, account.Did)
				types := eventTypesFor(t, s, account.Did)
				if scenario == "valid" || (method == "web" && scenario == "rotation") {
					if w.Code != 200 || !after.Repo.Active() {
						t.Fatalf("activation: %d %s; active=%t", w.Code, w.Body.String(), after.Repo.Active())
					}
					if !reflect.DeepEqual(types, []string{"account", "identity", "sync"}) {
						t.Fatalf("activation events: %v", types)
					}
				} else {
					if w.Code != 400 {
						t.Errorf("rejection: %d %s", w.Code, w.Body.String())
					}
					if !reflect.DeepEqual(before, after) {
						t.Error("rejected activation changed account state")
					}
					if len(types) != 0 {
						t.Errorf("rejected activation emitted events: %v", types)
					}
				}
			})
		}
	}
}

func TestAccountStatusWaitsForRepoWrite(t *testing.T) {
	for _, activate := range []bool{true, false} {
		t.Run(map[bool]string{true: "activate", false: "deactivate"}[activate], func(t *testing.T) {
			s := newTestServer(t)
			s.repoman = NewRepoMan(s)
			manager, persister := s.newTestEvtmanPersister(t)
			s.evtman = manager
			account := s.createTestAccount(t, "status.pds.test")
			s.seedGenesisRepo(t, account.Did, account.SigningKey)
			attachStatusDID(t, s, account, account.Did, "valid")
			if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", account.Did).Update("deactivated", activate).Error; err != nil {
				t.Fatal(err)
			}
			repo := mustRepoActor(t, s, account.Did)
			c, w := newRequestContext("POST", "/", "{}", nil)
			c.Set("repo", repo)
			paused, resume := make(chan struct{}), make(chan struct{})
			if err := s.db.Client().Callback().Raw().Before("gorm:raw").Register("pause-head", func(tx *gorm.DB) {
				if tx.Statement.SQL.String() == "UPDATE repos SET root = ?, rev = ? WHERE did = ?" {
					close(paused)
					<-resume
				}
			}); err != nil {
				t.Fatal(err)
			}
			writeDone := make(chan error, 1)
			go func() {
				_, err := s.repoman.applyWrites(context.Background(), repo.Repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("staged"), Record: rmPostRecord("staged")}}, nil, nil)
				writeDone <- err
			}()
			select {
			case <-paused:
			case err := <-writeDone:
				t.Fatalf("write did not reach head update: %v", err)
			case <-time.After(5 * time.Second):
				close(resume)
				t.Fatal("write did not reach head update")
			}
			statusDone := make(chan error, 1)
			go func() {
				if activate {
					statusDone <- s.handleServerActivateAccount(c)
				} else {
					statusDone <- s.handleServerDeactivateAccount(c)
				}
			}()
			select {
			case err := <-statusDone:
				close(resume)
				<-writeDone
				t.Fatalf("status changed before the write completed: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			close(resume)
			writeErr, statusErr := <-writeDone, <-statusDone
			if writeErr != nil || statusErr != nil || w.Code != 200 {
				t.Fatalf("write: %v; status: %v (%d)", writeErr, statusErr, w.Code)
			}
			var got []*firehose.Event
			if err := persister.Playback(context.Background(), 0, func(evt *firehose.Event) error {
				got = append(got, evt)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if activate {
				if len(got) != 3 || got[2].RepoSync == nil || got[2].RepoSync.Rev != currentRev(t, s, account.Did) {
					t.Fatal("activation did not announce the completed write")
				}
			} else if len(got) != 2 || got[0].RepoCommit == nil || got[1].RepoAccount == nil || got[1].RepoAccount.Active {
				t.Fatal("expected the completed commit before the deactivation event")
			}
		})
	}
}

// activationTestServer is a deactivated account whose DID document points at
// this PDS, with a session context loaded before any later status change.
func activationTestServer(t *testing.T) (*Server, *testAccount, *DbPersister, echo.Context, *httptest.ResponseRecorder) {
	t.Helper()
	s := newTestServer(t)
	manager, persister := s.newTestEvtmanPersister(t)
	s.evtman = manager
	account := s.createTestAccount(t, "activate.pds.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	attachStatusDID(t, s, account, account.Did, "valid")
	if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", account.Did).Update("deactivated", true).Error; err != nil {
		t.Fatal(err)
	}
	c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.activateAccount", "{}", nil)
	c.Set("repo", mustRepoActor(t, s, account.Did))
	return s, account, persister, c, w
}

func takeDown(t *testing.T, s *Server, did string) {
	t.Helper()
	if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", did).Update("takedown_ref", "test").Error; err != nil {
		t.Error(err)
	}
}

func assertRefusedTakendownActivation(t *testing.T, s *Server, did string, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != 400 || !strings.Contains(w.Body.String(), `"AccountTakedown"`) {
		t.Errorf("activation of a taken-down account: %d %s", w.Code, w.Body.String())
	}
	if after := mustRepoActor(t, s, did); !after.Repo.Deactivated {
		t.Error("a taken-down account was reactivated")
	}
	if types := eventTypesFor(t, s, did); len(types) != 0 {
		t.Errorf("refused activation emitted events: %v", types)
	}
}

// TestActivateAccountRefusesTakedown checks a takedown that lands after the
// session was authenticated: the reference refuses to activate a taken-down
// account, and cocoon announced it as active.
func TestActivateAccountRefusesTakedown(t *testing.T) {
	s, account, _, c, w := activationTestServer(t)
	takeDown(t, s, account.Did)
	if err := s.handleServerActivateAccount(c); err != nil {
		t.Fatal(err)
	}
	assertRefusedTakendownActivation(t, s, account.Did, w)
}

// TestActivateAccountRechecksTakedownUnderLock lands the takedown after the
// DID document check, just before the account is reloaded under the write
// lock.
func TestActivateAccountRechecksTakedownUnderLock(t *testing.T) {
	s, account, _, c, w := activationTestServer(t)
	loads := 0
	if err := s.db.Client().Callback().Row().Before("gorm:row").Register("takedown-before-reload", func(tx *gorm.DB) {
		if !strings.HasPrefix(tx.Statement.SQL.String(), "SELECT r.*, a.* FROM repos r") {
			return
		}
		// The second load is the reload under the lock.
		if loads++; loads == 2 {
			takeDown(t, s, account.Did)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.handleServerActivateAccount(c); err != nil {
		t.Fatal(err)
	}
	if loads < 2 {
		t.Fatalf("activation loaded the account %d time(s); want a reload under the lock after the DID check", loads)
	}
	assertRefusedTakendownActivation(t, s, account.Did, w)
}

// TestActivateAccountChecksDIDOutsideLock checks that the DID document fetch
// does not hold the account's write lock.
func TestActivateAccountChecksDIDOutsideLock(t *testing.T) {
	s, account, _, c, w := activationTestServer(t)
	unlock := s.lockRepoWrite(account.Did)
	fetched := make(chan struct{})
	var once sync.Once
	attachStatusDIDHook(t, s, account, account.Did, "valid", func() { once.Do(func() { close(fetched) }) })
	done := make(chan error, 1)
	go func() { done <- s.handleServerActivateAccount(c) }()
	select {
	case <-fetched:
	case <-time.After(5 * time.Second):
		unlock()
		<-done
		t.Fatal("the DID document was not fetched while the write lock was held")
	}
	unlock()
	if err := <-done; err != nil || w.Code != 200 {
		t.Fatalf("activation: %v %d %s", err, w.Code, w.Body.String())
	}
	got := eventTypesFor(t, s, account.Did)
	if !reflect.DeepEqual(got, []string{"account", "identity", "sync"}) {
		t.Fatalf("activation events: %v", got)
	}
}
