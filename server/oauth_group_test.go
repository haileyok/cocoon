package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"gorm.io/gorm"
)

// inOrder starts each of fns once those before it wait to be stored, and holds the turn
// until all do. So they are stored in one group, if it has room for them.
func inOrder(t *testing.T, s *Server, fns ...func()) {
	t.Helper()
	tx, err := s.db.Client().Statement.ConnPool.(gorm.ConnPoolBeginner).BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	q := &s.evtpersister.queue
	for i, fn := range fns {
		wg.Go(fn)
		for waiting := -1; waiting < i; time.Sleep(100 * time.Microsecond) {
			q.mu.Lock()
			if waiting = len(q.waiting) + len(q.shared) - 1; q.led {
				waiting++
			}
			q.mu.Unlock()
		}
	}
	if err := tx.(gorm.TxCommitter).Rollback(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
}

// PARs and commits that wait together are stored together. A PAR whose row can't be
// stored fails alone: the commits keep their events in order and without a gap, and the
// next ones still share their transactions.
func TestParInCommitGroups(t *testing.T) {
	const accounts, pars = 9, 4
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	attachOauthProvider(t, s)
	p := s.evtpersister
	var sent []*firehose.Event
	broadcast, transactions := p.Broadcast, 0
	p.Broadcast = func(e *firehose.Event) { sent = append(sent, e); broadcast(e) }
	var dids []string
	for i := range accounts {
		acct := s.createTestAccount(t, fmt.Sprintf("a%d.pds.test", i))
		s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
		dids = append(dids, acct.Did)
	}
	if err := s.db.Client().Exec("CREATE TRIGGER fail_par BEFORE INSERT ON oauth_authorization_requests WHEN NEW.parameters LIKE '%\"state\":\"bad\"%' BEGIN SELECT RAISE(ABORT, 'no room'); END").Error; err != nil {
		t.Fatal(err)
	}
	for round, bad := range []int{-1, 1, -1} { // which PAR fails
		sent, transactions = nil, 0
		p.AfterPersist = func() { transactions++ }
		first := p.Seq + 1
		var fns []func()
		errs := make([]error, accounts)
		for i, did := range dids {
			repo := mustRepoActor(t, s, did).Repo
			fns = append(fns, func() {
				_, errs[i] = s.repoman.applyWrites(t.Context(), repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: rmPostRecord(fmt.Sprint(round))}}, nil, nil)
			})
		}
		answers := make([]*httptest.ResponseRecorder, pars)
		for i := range pars {
			params := parParams()
			if params["state"] = fmt.Sprintf("%d of round %d", i, round); i == bad {
				params["state"] = "bad"
			}
			fns = append(fns, func() { answers[i] = pushParJSON(t, s, params) })
		}
		inOrder(t, s, fns...)

		for i, err := range errs {
			if err != nil {
				t.Errorf("round %d, commit %d: %v", round, i, err)
			}
		}
		stored := 0
		if err := s.db.Client().Raw("SELECT COUNT(*) FROM oauth_authorization_requests WHERE parameters LIKE ?", fmt.Sprintf("%%of round %d%%", round)).Scan(&stored).Error; err != nil {
			t.Fatal(err)
		}
		want := pars
		for i, rec := range answers {
			if i == bad {
				want--
				if rec.Code < 400 {
					t.Errorf("round %d: the bad PAR: %d %s", round, rec.Code, rec.Body)
				}
			} else if rec.Code != http.StatusCreated {
				t.Errorf("round %d, PAR %d: %d %s", round, i, rec.Code, rec.Body)
			}
		}
		if stored != want {
			t.Errorf("round %d: %d PARs stored, want %d", round, stored, want)
		}
		if len(sent) != accounts {
			t.Fatalf("round %d: sent %d events", round, len(sent))
		}
		for i, e := range sent {
			if e.Sequence() != first+int64(i) || e.RepoCommit == nil || e.RepoCommit.Repo != dids[i] {
				t.Errorf("round %d: event %d has number %d, want %d, of %s", round, i, e.Sequence(), first+int64(i), dids[i])
			}
		}
		// All together. If one fails, those before it, and then the others.
		if want := map[bool]int{true: 1, false: 2}[bad < 0]; transactions != want {
			t.Errorf("round %d: %d transactions with commits, want %d", round, transactions, want)
		}
		if n := len(p.queue.alone); n != 0 {
			t.Errorf("round %d: %d accounts go alone", round, n)
		}
	}
	for _, did := range dids {
		checkLinks(t, s, did)
	}
}
