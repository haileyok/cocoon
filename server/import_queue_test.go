package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/ipfs/go-cid"
	"gorm.io/gorm"
)

// sentImport is an importRepo request that runs in the background.
type sentImport struct {
	answer chan *httptest.ResponseRecorder
	cancel context.CancelFunc
}

func sendImport(t *testing.T, s *Server, account *testAccount, body io.Reader) *sentImport {
	t.Helper()
	repo, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.importRepo", "", map[string]string{"Content-Type": "application/vnd.ipld.car"})
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	r := c.Request().WithContext(ctx)
	r.Body, r.ContentLength = io.NopCloser(body), -1
	c.SetRequest(r)
	c.Set("repo", repo)
	sent := &sentImport{answer: make(chan *httptest.ResponseRecorder, 1), cancel: cancel}
	go func() {
		if err := s.handleRepoImportRepo(c); err != nil {
			t.Error(err)
		}
		sent.answer <- w
	}()
	return sent
}

func (i *sentImport) want(t *testing.T, code int, parts ...string) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case w := <-i.answer:
		for _, part := range parts {
			if !strings.Contains(w.Body.String(), part) {
				t.Errorf("answer %s lacks %q", w.Body, part)
			}
		}
		if w.Code != code {
			t.Errorf("import: %d %s, want %d", w.Code, w.Body, code)
		}
		return w
	case <-time.After(20 * time.Second):
		t.Fatal("no answer to an import")
		return nil
	}
}

func (i *sentImport) waits(t *testing.T) {
	t.Helper()
	select {
	case w := <-i.answer:
		t.Fatalf("answered instead of waiting: %d %s", w.Code, w.Body)
	case <-time.After(50 * time.Millisecond):
	}
}

// readCounter counts what is read through it.
type readCounter struct {
	io.Reader
	n atomic.Int64
}

func (r *readCounter) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.n.Add(int64(n))
	return n, err
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not so after 10 seconds: %s", what)
		}
	}
}

func importBody(t *testing.T, did, rkey string) []byte {
	t.Helper()
	root, all, _ := importFixture(t, did, []string{"app.bsky.feed.post/" + rkey})
	return importCAR(t, []cid.Cid{root}, all)
}

// Four imports sent at once by one account each took their CAR to memory. Now
// each begins to read its body when the one before it is done.
func TestImportsOfOneAccountTakeTurns(t *testing.T) {
	s := newTestServer(t)
	account := s.createTestAccount(t, "turns.pds.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	body := importBody(t, account.Did, "imported")

	arriving, send := io.Pipe()
	first := sendImport(t, s, account, arriving)
	if _, err := send.Write(body[:10]); err != nil { // it is reading
		t.Fatal(err)
	}
	var later []*sentImport
	var bodies []*readCounter
	for range 3 {
		r := &readCounter{Reader: bytes.NewReader(body)}
		bodies = append(bodies, r)
		later = append(later, sendImport(t, s, account, r))
	}
	for i := range later {
		later[i].waits(t)
		if n := bodies[i].n.Load(); n != 0 {
			t.Errorf("%d bytes of a waiting import were read", n)
		}
	}
	if _, err := send.Write(body[10:]); err != nil {
		t.Fatal(err)
	}
	send.Close()
	first.want(t, http.StatusOK)
	for _, i := range later {
		i.want(t, http.StatusOK)
	}
}

// What was sent after an import that failed goes on.
func TestImportAfterOneThatFailed(t *testing.T) {
	s := newTestServer(t)
	account := s.createTestAccount(t, "failed-first.pds.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)

	arriving, send := io.Pipe()
	first := sendImport(t, s, account, arriving)
	if _, err := send.Write([]byte("not")); err != nil {
		t.Fatal(err)
	}
	second := sendImport(t, s, account, bytes.NewReader(importBody(t, account.Did, "imported")))
	second.waits(t)
	send.Close()
	first.want(t, http.StatusBadRequest, `"InvalidRequest"`)
	second.want(t, http.StatusOK)
}

// A CAR takes a multiple of its size in memory once it is read, so the ones of
// different accounts take turns too. While one waits its body has arrived, so
// that a slow client holds up nobody and one that left is noticed.
func TestImportsTakeTurns(t *testing.T) {
	s := newTestServer(t)
	slow := s.createTestAccount(t, "slow.pds.test")
	s.seedGenesisRepo(t, slow.Did, slow.SigningKey)
	quick := s.createTestAccount(t, "quick.pds.test")
	s.seedGenesisRepo(t, quick.Did, quick.SigningKey)

	arriving, send := io.Pipe()
	stuck := sendImport(t, s, slow, arriving)
	if _, err := send.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if code, body := callImportRepo(t, s, quick, bytes.NewReader(importBody(t, quick.Did, "first"))); code != http.StatusOK {
		t.Fatalf("behind a slow client: %d %s", code, body)
	}
	send.CloseWithError(errors.New("gone"))
	stuck.want(t, http.StatusInternalServerError)

	done, err := s.imports.waitForTurn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	before := importState(t, s, slow.Did)
	body := importBody(t, slow.Did, "left")
	leaves := sendImport(t, s, slow, bytes.NewReader(body))
	eventually(t, "the body has arrived", func() bool { return s.imports.received.Load() == int64(len(body)) })
	leaves.waits(t)
	leaves.cancel()
	leaves.want(t, helpers.StatusClientClosedRequest)
	if !reflect.DeepEqual(before, importState(t, s, slow.Did)) {
		t.Error("an import whose client left while it waited was stored")
	}

	waiting := sendImport(t, s, quick, bytes.NewReader(importBody(t, quick.Did, "second")))
	waiting.waits(t)
	done()
	waiting.want(t, http.StatusOK)
	if n := s.imports.received.Load(); n != 0 {
		t.Errorf("%d bytes are still counted as received", n)
	}
}

// countWrites counts the statements that write, from when the test first asks.
func countWrites(t *testing.T, s *Server) *atomic.Int64 {
	t.Helper()
	var n atomic.Int64
	count := func(tx *gorm.DB) {
		if verb, _, _ := strings.Cut(strings.TrimSpace(tx.Statement.SQL.String()), " "); verb != "SELECT" {
			n.Add(1)
		}
	}
	for _, err := range []error{
		watched(s.db.Client()).Callback().Raw().After("gorm:raw").Register("count-writes", count),
		watched(s.db.Client()).Callback().Create().After("gorm:create").Register("count-writes", count),
		watched(s.db.Client()).Callback().Delete().After("gorm:delete").Register("count-writes", count),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return &n
}

// An import may wait for an hour. What happened to the account meanwhile
// decides, and is found out before any work: it used to be the last statement
// of the import's transaction that found the repo changed.
func TestImportLooksAtTheAccountAgain(t *testing.T) {
	for _, tc := range []struct {
		name, change string
		code         int
		want         string
	}{
		{"deleted", "DELETE FROM repos WHERE did = ?", http.StatusBadRequest, `{"error":"NotFound","message":"Repo not found"}`},
		{"taken down", "UPDATE repos SET takedown_ref = '1' WHERE did = ?", http.StatusBadRequest, `{"error":"AccountTakedown","message":"Invalid Request"}`},
		{"written to", "UPDATE repos SET rev = '3zzzzzzzzzz22' WHERE did = ?", http.StatusConflict, `{"error":"InvalidSwap","message":"repository changed during import"}`},
	} {
		for _, where := range []string{"account's other import", "turn", "repo lock"} {
			t.Run(tc.name+" before its "+where, func(t *testing.T) {
				s := newTestServer(t)
				account := s.createTestAccount(t, "changes.pds.test")
				s.seedGenesisRepo(t, account.Did, account.SigningKey)
				writes := countWrites(t, s)
				body := importBody(t, account.Did, "imported")
				var release func()
				var err error
				code := tc.code
				switch where {
				case "repo lock":
					release = s.lockRepoWrite(account.Did)
				case "turn":
					body = []byte("not a CAR") // which it doesn't get to find out
					release, err = s.imports.waitForTurn(t.Context())
				default:
					release, err = s.imports.accounts.lock(t.Context(), account.Did)
					if code == http.StatusConflict {
						code = http.StatusOK // it replaces what it finds after that
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				sent := sendImport(t, s, account, bytes.NewReader(body))
				sent.waits(t)
				if err := s.db.Exec(t.Context(), tc.change, nil, account.Did).Error; err != nil {
					t.Fatal(err)
				}
				writes.Store(0)
				release()
				w := sent.want(t, code)
				if code == http.StatusOK {
					return
				}
				if got := strings.TrimSpace(w.Body.String()); got != tc.want {
					t.Errorf("answer %s, want %s", got, tc.want)
				}
				if where == "account's other import" && w.Header().Get("Connection") != "close" {
					t.Error("the connection of a request with an unread body stays open")
				}
				if n := writes.Load(); n != 0 {
					t.Errorf("a refused import made %d statements that write", n)
				}
			})
		}
	}
}

// An import holds its turn while it waits for the repo's lock. An upload can
// keep that for as long as S3 takes to answer, and then every other account's
// imports waited for it, even once the client of this one had left.
func TestImportGivesUpItsTurnWithItsClient(t *testing.T) {
	s := newTestServer(t)
	busy := s.createTestAccount(t, "busy.pds.test")
	s.seedGenesisRepo(t, busy.Did, busy.SigningKey)
	other := s.createTestAccount(t, "other.pds.test")
	s.seedGenesisRepo(t, other.Did, other.SigningKey)

	defer s.lockRepoWrite(busy.Did)()
	leaves := sendImport(t, s, busy, bytes.NewReader(importBody(t, busy.Did, "left")))
	leaves.waits(t)
	waiting := sendImport(t, s, other, bytes.NewReader(importBody(t, other.Did, "waited")))
	waiting.waits(t)
	leaves.cancel()
	leaves.want(t, helpers.StatusClientClosedRequest)
	waiting.want(t, http.StatusOK)
}

// All waiting CARs together are limited: they are in files, but those may be
// on a disk in memory.
func TestReceivedImportsAreLimited(t *testing.T) {
	defer func(n int64) { maxReceivedImports = n }(maxReceivedImports)
	maxReceivedImports = 300_000
	s := newTestServer(t)
	var accounts []*testAccount
	for i := range 2 {
		account := s.createTestAccount(t, fmt.Sprintf("full%d.pds.test", i))
		s.seedGenesisRepo(t, account.Did, account.SigningKey)
		accounts = append(accounts, account)
	}
	arriving, send := io.Pipe()
	first := sendImport(t, s, accounts[0], arriving)
	if _, err := send.Write(make([]byte, 200_000)); err != nil {
		t.Fatal(err)
	}
	endless := &readCounter{Reader: newInfiniteReader()}
	w := sendImport(t, s, accounts[1], endless).want(t, http.StatusServiceUnavailable, `"TooManyImports"`)
	if w.Header().Get("Retry-After") == "" {
		t.Error("the answer doesn't say when to try again")
	}
	if n := endless.n.Load(); n > 200_000 {
		t.Errorf("read %d bytes where 100000 fit", n)
	}
	// It made room again.
	if code, body := callImportRepo(t, s, accounts[1], bytes.NewReader(importBody(t, accounts[1].Did, "fits"))); code != http.StatusOK {
		t.Errorf("a small import: %d %s", code, body)
	}
	send.Close()
	first.want(t, http.StatusBadRequest)
	if n := s.imports.received.Load(); n != 0 {
		t.Errorf("%d bytes are still counted as received", n)
	}
}
