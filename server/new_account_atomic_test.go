package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"gitlab.com/yawning/secp256k1-voi/secec"
	"gorm.io/gorm"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/repomodel"
)

// A new account exists whole and announced, or not at all. Its rows, its
// genesis repo and its events were separate writes, some on the request's
// context: a client that disconnected, or a database error, left an account
// with no handle or no repo, whose email and handle could not be used again.
// createAgent also never sent the #sync and #account it meant to.
func TestNewAccountIsWholeAndAnnounced(t *testing.T) {
	const handle = "newcomer.pds.test"
	for name, create := range map[string]func(ctx context.Context, s *Server) bool{
		"createAccount": func(ctx context.Context, s *Server) bool {
			body, _ := json.Marshal(map[string]any{"handle": handle, "email": "newcomer@test.invalid", "password": "correct-horse-battery-staple"})
			c, w := newRequestContext("POST", "/xrpc/com.atproto.server.createAccount", string(body), nil)
			c.SetRequest(c.Request().WithContext(ctx))
			if err := s.handleCreateAccount(c); err != nil {
				t.Fatal(err)
			}
			return w.Code == 200
		},
		"createAgent": func(ctx context.Context, s *Server) bool {
			_, err := s.CreateAgent(ctx, CreateAgentArgs{Handle: handle})
			return err == nil
		},
	} {
		for fault, table := range map[string]string{
			"none": "", "client gone": "", "no actor": "actors", "no genesis": "blocks", "no event": "event_records",
		} {
			t.Run(name+"/"+fault, func(t *testing.T) {
				s := newSubscribeTestServer(t)
				s.attachPlcClient(t, newPlcTestServer(t))
				cache := identity.NewMemCache(10)
				if err := cache.PutDid(handle, ""); err != nil {
					t.Fatal(err)
				}
				s.passport = identity.NewPassport(nil, cache)
				evts, stop, err := s.evtman.Subscribe(context.Background(), "relay", nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer stop()
				relay := &relayView{t, s, evts, repomodel.NewConsumer(func(did string) *secec.PublicKey {
					key, err := secec.NewPrivateKey(mustRepoActor(t, s, did).SigningKey)
					if err != nil {
						t.Fatal(err)
					}
					return key.PublicKey()
				})}

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "client gone" {
					if err := watched(s.db.Client()).Callback().Create().After("gorm:create").Register("test:disconnect", func(tx *gorm.DB) {
						if tx.Statement.Table == "repos" {
							cancel()
						}
					}); err != nil {
						t.Fatal(err)
					}
				}
				if table != "" {
					if err := s.db.Client().Exec("CREATE TRIGGER refuse BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT, 'disk full'); END").Error; err != nil {
						t.Fatal(err)
					}
				}
				ok := create(ctx, s)

				counts := map[string]int64{}
				for _, table := range []string{"repos", "actors", "blocks"} {
					var n int64
					if err := s.db.Client().Table(table).Count(&n).Error; err != nil {
						t.Fatal(err)
					}
					counts[table] = n
				}
				if fault == "none" && !ok {
					t.Fatal("creation failed")
				}
				if counts["repos"] == 0 && !ok {
					if counts["actors"]+counts["blocks"] != 0 {
						t.Errorf("a failed creation left %v", counts)
					}
					if got := relay.follow(); len(got) > 0 {
						t.Errorf("a failed creation sent %v", got)
					}
					return
				}
				if counts["actors"] != 1 || counts["blocks"] != 2 {
					t.Fatalf("a half-made account: %v (reported success: %t)", counts, ok)
				}
				if got := strings.Join(relay.follow(), " "); got != "#identity #account #commit #sync" {
					t.Errorf("announced with %q, want #identity #account #commit #sync", got)
				}
				actor, err := s.getActorByHandle(context.Background(), handle)
				if err != nil {
					t.Fatal(err)
				}
				writeRecord(t, s, actor.Did, "first", "hello")
				relay.follow()
			})
		}
	}
}
