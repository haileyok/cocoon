package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"gorm.io/gorm"
)

// inOrder starts each of fns once those before it wait to be stored, and holds the turn
// until all do. So they are stored in one group, if it has room for them, however slow the
// machine is.
func inOrder(t *testing.T, s *Server, fns ...func()) {
	t.Helper()
	defer func(limit time.Duration) { groupTime = limit }(groupTime)
	groupTime = time.Hour
	tx, err := s.db.Client().Statement.ConnPool.(gorm.ConnPoolBeginner).BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	q, late := &s.evtpersister.queue, time.Now().Add(30*time.Second)
	for i, fn := range fns {
		wg.Go(fn)
		for waiting := -1; waiting < i; time.Sleep(100 * time.Microsecond) {
			if time.Now().After(late) {
				_ = tx.(gorm.TxCommitter).Rollback()
				wg.Wait()
				t.Fatalf("function %d doesn't wait to be stored in a group", i)
			}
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

// OAuth refreshes stored with commits end as they do one by one, also if the group is
// stored again because a commit fails. If two bring the same token, one gets the next
// one, and the other one is a replay, which ends the session.
func TestOauthRefreshInCommitGroups(t *testing.T) {
	run := func(t *testing.T, commits int, failing bool) (outcome string) {
		limit := groupCommits
		t.Cleanup(func() { groupCommits = limit })
		groupCommits = commits
		s, account := endpointTestServer(t)
		s.evtman = s.newTestEvtman(t)
		s.repoman = NewRepoMan(s)
		exchange := seedExchangeCodes(t, s, account, nil, "code-1", "code-2")
		var tokens []string
		for _, code := range []string{"code-1", "code-2"} {
			var got OauthTokenResponse
			if rec := tokenRequest(t, s, exchange(code, ""), ""); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
				t.Fatalf("exchange: %d %s", rec.Code, rec.Body)
			}
			tokens = append(tokens, got.RefreshToken)
		}
		_, missing := blobRecord(t, "not uploaded")
		var fns []func()
		errs := make([]error, 11)
		for i := range errs {
			acct := s.createTestAccount(t, fmt.Sprintf("a%d.pds.test", i))
			s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
			repo, rec := mustRepoActor(t, s, acct.Did).Repo, rmPostRecord("x")
			if failing && i == 10 {
				rec = &missing
			}
			fns = append(fns, func() {
				_, errs[i] = s.repoman.applyWrites(t.Context(), repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: rec}}, nil, nil)
			})
		}
		answers := make([]*httptest.ResponseRecorder, 3)
		for i, token := range []string{tokens[0], tokens[0], tokens[1]} {
			form := url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {token}}
			fns = append(fns, func() { answers[i] = tokenRequest(t, s, form, "") })
		}
		transactions := 0
		s.evtpersister.AfterPersist = func() { transactions++ }
		inOrder(t, s, fns...)
		for i, err := range errs {
			if (err != nil) != (failing && i == 10) {
				t.Errorf("commit %d: %v", i, err)
			}
		}
		if commits > 1 && transactions != 1 {
			t.Errorf("%d transactions with commits, so they weren't stored together", transactions)
		}
		var next OauthTokenResponse
		for i, rec := range answers {
			body := rec.Body.String()
			if rec.Code == 200 {
				if err := json.Unmarshal(rec.Body.Bytes(), &next); err != nil || next.RefreshToken == "" {
					t.Errorf("refresh %d: %s", i, body)
				}
				body = "a new token"
			}
			outcome += fmt.Sprintf("%d: %d %s\n", i, rec.Code, body)
		}
		// The last one's session goes on, with the token that it was given.
		rec := tokenRequest(t, s, url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {next.RefreshToken}}, "")
		var used int
		if err := s.db.Client().Raw("SELECT COUNT(*) FROM oauth_used_refresh_tokens").Scan(&used).Error; err != nil {
			t.Fatal(err)
		}
		return outcome + fmt.Sprintf("refreshed again: %d. %d sessions, %d used tokens", rec.Code, countOauthTokens(t, s), used)
	}
	want := run(t, 1, false)
	t.Log(want)
	if !strings.Contains(want, "0: 200") || !strings.Contains(want, "1: 400") || !strings.Contains(want, "2: 200") || !strings.Contains(want, "again: 200. 1 sessions, 3 used") {
		t.Errorf("one by one:\n%s", want)
	}
	for _, failing := range []bool{false, true} {
		if got := run(t, 64, failing); got != want {
			t.Errorf("together, with a commit that fails: %t:\n%s\none by one:\n%s", failing, got, want)
		}
	}
}

// A session can end between two attempts to store a group. Then a refresh that was in
// both isn't answered with the token of the first one.
func TestOauthRefreshOfSessionEndedBetweenAttempts(t *testing.T) {
	s, account := endpointTestServer(t)
	exchange := seedExchangeCodes(t, s, account, nil, "code")
	var got OauthTokenResponse
	if rec := tokenRequest(t, s, exchange("code", ""), ""); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
		t.Fatalf("exchange: %d %s", rec.Code, rec.Body)
	}
	form := url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {got.RefreshToken}}
	attempts := 0
	var ended, failed error
	var rec *httptest.ResponseRecorder
	inOrder(t, s, func() {
		ended = s.evtpersister.storeShared(t.Context(), 1, func(ctx context.Context, tx *db.DB) error {
			if attempts++; attempts == 1 {
				return nil
			}
			return tx.Exec(ctx, "DELETE FROM oauth_tokens", nil).Error
		})
	}, func() { rec = tokenRequest(t, s, form, "") }, func() {
		failed = s.evtpersister.storeShared(t.Context(), 1, func(context.Context, *db.DB) error { return errors.New("no room") })
	})
	if ended != nil || failed == nil || attempts != 2 {
		t.Fatalf("%d attempts, %v, %v", attempts, ended, failed)
	}
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "invalid_grant") {
		t.Errorf("refresh of a session that has ended: %d %s", rec.Code, rec.Body)
	}
}
