package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/db"
)

// Preferences that are stored with commits end up as they do one by one: of two for one
// account the later one counts, and it finds what the earlier one stored. That also holds
// if the group is stored again because a commit fails. One for an account that is gone
// takes no other along.
func TestPutPreferencesInCommitGroups(t *testing.T) {
	const accounts = 17 // the last one's commit comes after the preferences
	personal := `{"$type":"` + personalDetailsPref + `","birthDate":"2000-01-01T00:00:00.000Z"}`
	list := func(prefs ...string) []preference {
		return parsePreferences([]byte(`{"preferences":[` + strings.Join(prefs, ",") + `]}`))
	}
	tags := func(tag string) string {
		return `{"$type":"app.bsky.actor.defs#interestsPref","tags":["` + tag + `"]}`
	}
	for _, failing := range []bool{false, true} {
		t.Run(fmt.Sprintf("a commit fails: %t", failing), func(t *testing.T) {
			s := newTestServer(t)
			s.evtman = s.newTestEvtman(t)
			s.repoman = NewRepoMan(s)
			p := s.evtpersister
			_, missing := blobRecord(t, "not uploaded")
			var dids []string
			var fns []func()
			errs := make([]error, accounts)
			for i := range accounts {
				acct := s.createTestAccount(t, fmt.Sprintf("a%d.pds.test", i))
				s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
				dids = append(dids, acct.Did)
				repo, rec := mustRepoActor(t, s, acct.Did).Repo, rmPostRecord("x")
				if failing && i == accounts-1 {
					rec = &missing
				}
				fns = append(fns, func() {
					_, errs[i] = s.repoman.applyWrites(t.Context(), repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: rec}}, nil, nil)
				})
			}
			puts := []struct {
				did   string
				prefs []preference
				full  bool
			}{
				{dids[0], list(personal, tags("first")), true},
				{"did:plc:gone", list(tags("gone")), true},
				{dids[0], list(tags("second")), false}, // may not see the birth date
				{dids[1], list(tags("other")), true},
				{dids[0], list(tags("third")), false},
			}
			put := make([]error, len(puts))
			for i, x := range puts {
				fns = append(fns, func() { put[i] = s.replacePreferences(t.Context(), x.did, x.prefs, x.full) })
			}
			before, transactions := p.Seq, 0
			p.AfterPersist = func() { transactions++ }
			inOrder(t, s, fns...)

			stored := accounts
			if failing {
				stored--
			}
			for i, err := range errs {
				if (err != nil) != (i >= stored) {
					t.Errorf("commit %d: %v", i, err)
				}
			}
			if transactions != 1 || p.Seq != before+int64(stored) {
				t.Errorf("%d transactions, %d events, want 1 and %d", transactions, p.Seq-before, stored)
			}
			for i, err := range put {
				if want := map[bool]error{true: sql.ErrNoRows}[i == 1]; !errors.Is(err, want) {
					t.Errorf("preferences %d: %v, want %v", i, err, want)
				}
			}
			for did, want := range map[string]string{
				dids[0]: `{"preferences":[` + personal + `,` + tags("third") + `]}`,
				dids[1]: `{"preferences":[` + tags("other") + `]}`,
			} {
				if got := storedPreferences(t, s, did); !sameJSON(t, got, want) {
					t.Errorf("stored %s, want %s", got, want)
				}
			}
		})
	}
}

// Preferences that are refused never wait for other writes.
func TestRefusedPreferencesDontWait(t *testing.T) {
	s, account := endpointTestServer(t)
	auth := sessionHeader(t, s, account.Did)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := s.db.Transaction(t.Context(), func(tx *db.DB) error { // has the turn
		for body, want := range map[string]int{
			`{"preferences":[{"$type":"a"}]}`: 400,
			`{"preferences":[{"$type":"app.bsky.actor.defs#adultContentPref","enabled":"yes"}]}`:                              400,
			`{"preferences":[{"$type":"app.bsky.actor.defs#interestsPref","tags":["` + strings.Repeat("a", 300<<10) + `"]}]}`: 413,
		} {
			r := httptest.NewRequestWithContext(ctx, "POST", "/xrpc/app.bsky.actor.putPreferences", strings.NewReader(body))
			r.Header.Set("Authorization", auth["Authorization"])
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, r)
			if w.Code != want {
				t.Errorf("%.80s: %d %s, want %d", body, w.Code, w.Body, want)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
