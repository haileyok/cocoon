package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gorm.io/gorm"
)

// A status change and the events announcing it happen together or not at all.
// They were separate writes on the request's context, so an admin or owner
// whose connection dropped between them left an account taken down,
// deactivated or active with no event: relays went on serving it, or went on
// hiding it, until its status next changed.
func TestAccountStatusChangesWithItsEvents(t *testing.T) {
	const admin = "com.atproto.admin.updateSubjectStatus"
	for _, tc := range []struct {
		name, nsid, body    string
		deactivated, downed bool // before
		want                string
	}{
		{"deactivateAccount", "com.atproto.server.deactivateAccount", `{}`, false, false, "#account"},
		{"activateAccount", "com.atproto.server.activateAccount", ``, true, false, "#account #identity #sync"},
		{"admin deactivate", admin, `"deactivated":{"applied":true}`, false, false, "#account"},
		{"admin activate", admin, `"deactivated":{"applied":false}`, true, false, "#account #identity #sync"},
		{"takedown", admin, `"takedown":{"applied":true}`, false, false, "#account"},
		{"lift takedown", admin, `"takedown":{"applied":false}`, false, true, "#account"},
	} {
		for _, fault := range []string{"none", "client gone", "event refused"} {
			t.Run(tc.name+"/"+fault, func(t *testing.T) {
				s, acct := endpointTestServer(t)
				s.repoman = NewRepoMan(s)
				s.evtman = s.newTestEvtman(t)
				s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
				attachStatusDID(t, s, acct, acct.Did, "valid")
				if err := s.db.Client().Exec("UPDATE repos SET deactivated = ?, takedown_ref = ? WHERE did = ?",
					tc.deactivated, map[bool]any{true: "admin", false: nil}[tc.downed], acct.Did).Error; err != nil {
					t.Fatal(err)
				}
				before := mustRepoActor(t, s, acct.Did).Repo
				relay := newRelayView(t, s, acct)

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				body := tc.body
				if tc.nsid == admin {
					body = `{"subject":{"$type":"com.atproto.admin.defs#repoRef","did":"` + acct.Did + `"},` + body + `}`
				}
				r := httptest.NewRequest("POST", "/xrpc/"+tc.nsid, strings.NewReader(body)).WithContext(ctx)
				r.Header.Set("Content-Type", "application/json")
				r.SetBasicAuth("admin", s.config.AdminPassword)
				if tc.nsid != admin {
					sess, err := s.createSession(ctx, &before)
					if err != nil {
						t.Fatal(err)
					}
					r.Header.Set("Authorization", "Bearer "+sess.AccessToken)
				}
				switch fault {
				case "client gone":
					// Just after the status is written.
					if err := watched(s.db.Client()).Callback().Raw().After("gorm:raw").Register("test:disconnect", func(tx *gorm.DB) {
						if strings.HasPrefix(tx.Statement.SQL.String(), "UPDATE repos SET") {
							cancel()
						}
					}); err != nil {
						t.Fatal(err)
					}
				case "event refused":
					if err := s.db.Client().Exec("CREATE TRIGGER refuse BEFORE INSERT ON event_records BEGIN SELECT RAISE(ABORT, 'disk full'); END").Error; err != nil {
						t.Fatal(err)
					}
				}
				w := httptest.NewRecorder()
				s.echo.ServeHTTP(w, r)

				after := mustRepoActor(t, s, acct.Did).Repo
				changed := after.Deactivated != before.Deactivated || after.TakenDown() != before.TakenDown()
				events := strings.Join(relay.follow(), " ")
				if changed && events != tc.want || !changed && events != "" {
					t.Errorf("status changed: %t, but events sent: %q (want %q with a change)", changed, events, tc.want)
				}
				if changed != (w.Code == http.StatusOK) {
					t.Errorf("status changed: %t, answered %d", changed, w.Code)
				}
				if fault == "none" && !changed {
					t.Errorf("nothing changed: %d %s", w.Code, w.Body.String())
				}
			})
		}
	}
}
