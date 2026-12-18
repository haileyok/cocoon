package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func TestActivateAccountValidatesDID(t *testing.T) {
	refusals := map[string]string{
		"endpoint":        `400 {"error":"InvalidRequest","message":"DID document atproto_pds service endpoint does not match PDS public url"}`,
		"signing":         `400 {"error":"InvalidRequest","message":"DID document verification method does not match expected signing key"}`,
		"rotation":        `400 {"error":"InvalidRequest","message":"Server rotation key not included in PLC DID data"}`,
		"plc/unavailable": `502 {"error":"UpstreamFailure","message":"Unable to perform PLC operation"}`,
		"plc/malformed":   `500 {"error":"InternalServerError","message":"Internal Server Error"}`,
		"web/unavailable": `400 {"error":"InvalidRequest","message":"Could not resolve DID"}`,
		"web/malformed":   `400 {"error":"InvalidRequest","message":"Could not resolve DID"}`,
	}
	for _, method := range []string{"plc", "web"} {
		for _, scenario := range []string{"valid", "endpoint", "signing", "rotation", "unavailable", "malformed"} {
			t.Run(method+"/"+scenario, func(t *testing.T) {
				s := newTestServer(t)
				persister, err := NewDbPersister(s.db.Client(), time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				s.evtpersister = persister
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
					want := cmp.Or(refusals[scenario], refusals[method+"/"+scenario])
					if got := fmt.Sprintf("%d %s", w.Code, w.Body.String()); got != want {
						t.Errorf("rejection: %s, want %s", got, want)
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
			if err := watched(s.db.Client()).Callback().Raw().Before("gorm:raw").Register("pause-head", func(tx *gorm.DB) {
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
	if want := `{"error":"AccountNotFound","message":"user not found"}`; w.Code != 400 || w.Body.String() != want {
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
	fetches := countDIDFetches(t, s, account)
	takeDown(t, s, account.Did)
	if err := s.handleServerActivateAccount(c); err != nil {
		t.Fatal(err)
	}
	assertRefusedTakendownActivation(t, s, account.Did, w)
	// The takedown is caught before the DID document is fetched.
	if n := fetches.Load(); n != 0 {
		t.Errorf("fetched the DID document %d time(s) for a taken-down account; want 0", n)
	}
}

// countDIDFetches counts the account's DID document (PLC data) fetches.
func countDIDFetches(t *testing.T, s *Server, account *testAccount) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	attachStatusDIDHook(t, s, account, account.Did, "valid", func() { n.Add(1) })
	return &n
}

// onReloadUnderLock runs change just before activateAccount reloads the
// account under the write lock: its second load, after the DID check.
func onReloadUnderLock(t *testing.T, s *Server, change func()) {
	t.Helper()
	loads := 0
	if err := watched(s.db.Client()).Callback().Row().Before("gorm:row").Register("change-before-reload", func(tx *gorm.DB) {
		if strings.HasPrefix(tx.Statement.SQL.String(), "SELECT "+accountColumns+" FROM repos r") {
			if loads++; loads == 2 {
				change()
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
}

// TestActivateAccountRechecksChangedDIDConfig changes what the DID document
// must match between the DID check and the reload under the lock: the check
// runs again, and refuses once the document no longer matches.
func TestActivateAccountRechecksChangedDIDConfig(t *testing.T) {
	t.Run("handle", func(t *testing.T) {
		s, account, _, c, w := activationTestServer(t)
		fetches := countDIDFetches(t, s, account)
		onReloadUnderLock(t, s, func() {
			if err := s.db.Client().Model(&models.Actor{}).Where("did = ?", account.Did).Update("handle", "renamed.pds.test").Error; err != nil {
				t.Error(err)
			}
		})
		if err := s.handleServerActivateAccount(c); err != nil {
			t.Fatal(err)
		}
		if n := fetches.Load(); n != 2 {
			t.Errorf("fetched the DID document %d time(s); want 2 after a handle change", n)
		}
		// The handle is not in what the PLC data must match.
		if w.Code != 200 {
			t.Errorf("activation: %d %s", w.Code, w.Body.String())
		}
	})
	t.Run("signing key", func(t *testing.T) {
		s, account, _, c, w := activationTestServer(t)
		fetches := countDIDFetches(t, s, account)
		rotated, err := atcrypto.GenerateK256()
		if err != nil {
			t.Fatal(err)
		}
		onReloadUnderLock(t, s, func() {
			if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", account.Did).Update("signing_key", rotated.Bytes()).Error; err != nil {
				t.Error(err)
			}
		})
		if err := s.handleServerActivateAccount(c); err != nil {
			t.Fatal(err)
		}
		if n := fetches.Load(); n != 2 {
			t.Errorf("fetched the DID document %d time(s); want 2 after a key rotation", n)
		}
		if w.Code != 400 {
			t.Errorf("activation with a signing key the document lacks: %d %s", w.Code, w.Body.String())
		}
		if after := mustRepoActor(t, s, account.Did); !after.Repo.Deactivated {
			t.Error("the account was activated")
		}
		if types := eventTypesFor(t, s, account.Did); len(types) != 0 {
			t.Errorf("refused activation emitted events: %v", types)
		}
	})
}

// TestActivateAccountFetchesDIDOnce checks that an unchanged account's DID
// document is fetched once, outside the lock, and not again under it.
func TestActivateAccountFetchesDIDOnce(t *testing.T) {
	s, account, _, c, w := activationTestServer(t)
	fetches := countDIDFetches(t, s, account)
	if err := s.handleServerActivateAccount(c); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 {
		t.Fatalf("activation: %d %s", w.Code, w.Body.String())
	}
	if n := fetches.Load(); n != 1 {
		t.Errorf("fetched the DID document %d time(s); want 1", n)
	}
}

// TestActivateAccountFailsWholeWhenStatusReadFails makes the status read
// behind the #account event fail: the activation is undone and sends nothing,
// rather than leaving an active account relays were not told of.
func TestActivateAccountFailsWholeWhenStatusReadFails(t *testing.T) {
	s, account, persister, c, w := activationTestServer(t)
	updated := false
	if err := watched(s.db.Client()).Callback().Raw().After("gorm:raw").Register("saw-update", func(tx *gorm.DB) {
		updated = updated || strings.HasPrefix(tx.Statement.SQL.String(), "UPDATE repos SET deactivated")
	}); err != nil {
		t.Fatal(err)
	}
	if err := watched(s.db.Client()).Callback().Row().Before("gorm:row").Register("fail-status-read", func(tx *gorm.DB) {
		if updated {
			_ = tx.AddError(errors.New("injected status read failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.handleServerActivateAccount(c); err != nil {
		t.Fatal(err)
	}
	if !updated || w.Code != 500 {
		t.Fatalf("activation: %d %s (status written: %t)", w.Code, w.Body.String(), updated)
	}
	if err := watched(s.db.Client()).Callback().Row().Remove("fail-status-read"); err != nil {
		t.Fatal(err)
	}
	if !mustRepoActor(t, s, account.Did).Repo.Deactivated {
		t.Fatal("the account was activated without being announced")
	}
	var got []*firehose.Event
	if err := persister.Playback(context.Background(), 0, func(evt *firehose.Event) error {
		got = append(got, evt)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("want no events; got %+v", got)
	}
}

// TestActivateAccountRechecksTakedownUnderLock lands the takedown after the
// DID document check, just before the account is reloaded under the write
// lock.
func TestActivateAccountRechecksTakedownUnderLock(t *testing.T) {
	s, account, _, c, w := activationTestServer(t)
	loads := 0
	if err := watched(s.db.Client()).Callback().Row().Before("gorm:row").Register("takedown-before-reload", func(tx *gorm.DB) {
		if !strings.HasPrefix(tx.Statement.SQL.String(), "SELECT "+accountColumns+" FROM repos r") {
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
