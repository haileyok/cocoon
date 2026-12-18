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

// Codes exchanged with commits end as they do one by one, also if the group is stored
// again because a commit fails. A code that has been presented is used up, whatever comes
// of it, and what fails afterwards doesn't bring it back. Of two exchanges of one code
// the first gets a session, which stays: the reference looks for one to end when it finds
// no code, and there is none yet.
func TestCodesInCommitGroups(t *testing.T) {
	limit := groupCommits
	t.Cleanup(func() { groupCommits = limit })
	run := func(t *testing.T, commits int, failing bool) (outcome string) {
		groupCommits = commits
		s, account := endpointTestServer(t)
		s.evtman = s.newTestEvtman(t)
		s.repoman = NewRepoMan(s)
		codes := []string{"good", "twice", "expired", "wrong verifier", "wrong client", "wrong redirect_uri", "not stored", "also good"}
		exchange := seedExchangeCodes(t, s, account, nil, codes...)
		if err := errors.Join(
			s.db.Exec(t.Context(), "UPDATE oauth_authorization_requests SET expires_at = ? WHERE code = 'expired'", nil, time.Now().Add(-time.Minute)).Error,
			s.db.Exec(t.Context(), "CREATE TRIGGER fail_token BEFORE INSERT ON oauth_tokens WHEN NEW.code = 'not stored' BEGIN SELECT RAISE(ABORT, 'no room'); END", nil).Error,
		); err != nil {
			t.Fatal(err)
		}
		_, missing := blobRecord(t, "not uploaded")
		var fns []func()
		errs := make([]error, 9)
		for i := range errs {
			acct := s.createTestAccount(t, fmt.Sprintf("a%d.pds.test", i))
			s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
			repo, rec := mustRepoActor(t, s, acct.Did).Repo, rmPostRecord("x")
			if failing && i == len(errs)-1 {
				rec = &missing
			}
			fns = append(fns, func() {
				_, errs[i] = s.repoman.applyWrites(t.Context(), repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: rec}}, nil, nil)
			})
		}
		asked := append(codes, "twice", "unknown")
		answers := make([]*httptest.ResponseRecorder, len(asked))
		for i, code := range asked {
			form := exchange(code, "")
			switch code {
			case "wrong verifier":
				form.Set("code_verifier", strings.Repeat("x", 43))
			case "wrong client":
				form.Set("client_id", "http://localhost/")
			case "wrong redirect_uri":
				form.Set("redirect_uri", "http://127.0.0.1/other")
			}
			fns = append(fns, func() { answers[i] = tokenRequest(t, s, form, "") })
		}
		transactions := 0
		s.evtpersister.AfterPersist = func() { transactions++ }
		inOrder(t, s, fns...)

		for i, err := range errs {
			if (err != nil) != (failing && i == len(errs)-1) {
				t.Errorf("commit %d: %v", i, err)
			}
		}
		if commits > 1 && transactions != 1 {
			t.Errorf("%d transactions with commits, so they weren't stored together", transactions)
		}
		refresh := func(rec *httptest.ResponseRecorder) int {
			var got OauthTokenResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.RefreshToken == "" {
				t.Errorf("a session without a refresh token: %s", rec.Body)
			}
			return tokenRequest(t, s, url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {got.RefreshToken}}, "").Code
		}
		for i, rec := range answers {
			body := rec.Body.String()
			if rec.Code == 200 {
				body = fmt.Sprintf("a session, refreshed: %d", refresh(rec))
			}
			outcome += fmt.Sprintf("%s: %d %s\n", asked[i], rec.Code, strings.TrimSpace(body))
		}
		outcome += fmt.Sprintf("%d codes and %d sessions left\n", countAuthRequests(t, s), countOauthTokens(t, s))
		// Presented again, a code ends the session that came from it, and no other.
		for _, code := range []string{"good", "not stored"} {
			outcome += fmt.Sprintf("%s again: %d, %d sessions left\n", code, tokenRequest(t, s, exchange(code, ""), "").Code, countOauthTokens(t, s))
		}
		return outcome
	}
	refused := func(description string) string {
		return fmt.Sprintf(`400 {"error":"invalid_grant","error_description":%q}`, description)
	}
	want := "good: 200 a session, refreshed: 200\n" +
		"twice: 200 a session, refreshed: 200\n" +
		"expired: " + refused("This code has expired") + "\n" +
		"wrong verifier: " + refused("Invalid code_verifier") + "\n" +
		"wrong client: " + refused("Token was not issued to this client") + "\n" +
		"wrong redirect_uri: " + refused("The redirect_uri parameter must match the one used in the authorization request") + "\n" +
		`not stored: 500 {"error":"server_error","error_description":"Server error"}` + "\n" +
		"also good: 200 a session, refreshed: 200\n" +
		"twice: " + refused("Invalid code") + "\n" +
		"unknown: " + refused(unknownCode("unknown")) + "\n" +
		"0 codes and 3 sessions left\n" +
		"good again: 400, 2 sessions left\n" +
		"not stored again: 400, 2 sessions left\n"
	for _, c := range []struct {
		commits int
		failing bool
	}{{1, false}, {64, false}, {64, true}} {
		if got := run(t, c.commits, c.failing); got != want {
			t.Errorf("up to %d together, with a commit that fails: %t:\n%s\nwant:\n%s", c.commits, c.failing, got, want)
		}
	}
}

// Two exchanges that have both found the code, and use it up in the same transaction: the
// first gets a session, and it stays. The writes around them show that it is the same.
func TestCodeUsedTwiceInOneGroup(t *testing.T) {
	s, account := endpointTestServer(t)
	exchange := seedExchangeCodes(t, s, account, nil, "code")
	var in [2]*db.DB
	var answers [2]*httptest.ResponseRecorder
	mark := func(i int) func() {
		return func() {
			if err := s.evtpersister.storeShared(t.Context(), 1, func(_ context.Context, tx *db.DB) error { in[i] = tx; return nil }); err != nil {
				t.Error(err)
			}
		}
	}
	redeem := func(i int) func() {
		return func() { answers[i] = tokenRequest(t, s, exchange("code", ""), "") }
	}
	inOrder(t, s, mark(0), redeem(0), redeem(1), mark(1))
	if in[0] == nil || in[0] != in[1] {
		t.Fatal("not stored in one group")
	}
	if answers[0].Code != 200 || countOauthTokens(t, s) != 1 || countAuthRequests(t, s) != 0 {
		t.Errorf("first: %d %s; %d sessions, %d codes", answers[0].Code, answers[0].Body, countOauthTokens(t, s), countAuthRequests(t, s))
	}
	assertOauthError(t, answers[1], 400, "invalid_grant", "Invalid code")
}

// A code can be used up between two attempts to store a group. Then an exchange that was
// in both gets no session.
func TestCodeUsedBetweenAttempts(t *testing.T) {
	s, account := endpointTestServer(t)
	exchange := seedExchangeCodes(t, s, account, nil, "code")
	attempts := 0
	var used, failed error
	var rec *httptest.ResponseRecorder
	inOrder(t, s, func() {
		used = s.evtpersister.storeShared(t.Context(), 1, func(ctx context.Context, tx *db.DB) error {
			if attempts++; attempts == 1 {
				return nil
			}
			return tx.Exec(ctx, "DELETE FROM oauth_authorization_requests", nil).Error
		})
	}, func() { rec = tokenRequest(t, s, exchange("code", ""), "") }, func() {
		failed = s.evtpersister.storeShared(t.Context(), 1, func(context.Context, *db.DB) error { return errors.New("no room") })
	})
	if used != nil || failed == nil || attempts != 2 {
		t.Fatalf("%d attempts, %v, %v", attempts, used, failed)
	}
	if assertInvalidGrant(t, rec); countOauthTokens(t, s) != 0 {
		t.Errorf("%d sessions from a code that was used up", countOauthTokens(t, s))
	}
}

// A change of the password ends all sessions, and would miss one that is stored after it.
// So that isn't stored, also if the change comes between two attempts to store it, but if
// the change fails, it is.
func TestSessionOfCodeAfterPasswordChange(t *testing.T) {
	for _, c := range []struct {
		name            string
		first, second   bool  // whether the attempt changes the password
		changeErr, fail error // of the change in the second attempt, and of another write
		attempts        int
	}{
		{"changed", true, false, nil, nil, 1},
		{"changed between two attempts", false, true, nil, errors.New("no room"), 2},
		{"changed only in the attempt that fails", true, true, errors.New("too late"), errors.New("no room"), 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, account := endpointTestServer(t)
			auth, form := authorizationCodeFixture(t, s, account)
			auth.Parameters.Scope = "atproto include:com.example.permissions"
			if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
				t.Fatal(err)
			}
			resolving, resolved := make(chan struct{}), make(chan struct{})
			s.scopeResolver = codeExchangeResolver(func(context.Context) { close(resolving); <-resolved })
			answer := make(chan *httptest.ResponseRecorder, 1)
			go func() { answer <- tokenRequest(t, s, form, "") }()
			<-resolving
			attempts := 0
			var changed, failed error
			var rec *httptest.ResponseRecorder
			inOrder(t, s, func() {
				changed = s.evtpersister.storeShared(t.Context(), 1, func(ctx context.Context, tx *db.DB) error {
					if attempts++; attempts == 1 && !c.first || attempts == 2 && !c.second {
						return nil
					}
					if attempts == 2 && c.changeErr != nil {
						return c.changeErr
					}
					return tx.Exec(ctx, "UPDATE repos SET session_version = session_version + 1 WHERE did = ?", nil, account.Did).Error
				})
			}, func() { close(resolved); rec = <-answer }, func() {
				failed = s.evtpersister.storeShared(t.Context(), 1, func(context.Context, *db.DB) error { return c.fail })
			})
			if !errors.Is(changed, c.changeErr) || !errors.Is(failed, c.fail) || attempts != c.attempts {
				t.Fatalf("%d attempts, %v, %v", attempts, changed, failed)
			}
			if c.changeErr != nil {
				if rec.Code != 200 || countOauthTokens(t, s) != 1 {
					t.Errorf("%d %s, %d sessions, though the password wasn't changed", rec.Code, rec.Body, countOauthTokens(t, s))
				}
				return
			}
			assertOauthError(t, rec, 400, "invalid_grant", "Session revoked")
			if n := countOauthTokens(t, s); n != 0 {
				t.Errorf("%d sessions after a change of the password", n)
			}
		})
	}
}
