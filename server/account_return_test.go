package server

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// oldBlockCount is how many blocks leaveMuch stores.
const oldBlockCount = 500

// leaveMuch stores what takes the deletion of did several steps.
func leaveMuch(t *testing.T, s *Server, did string) {
	t.Helper()
	blob := models.Blob{Did: did, Cid: []byte("the same blob"), CreatedAt: "now", Storage: "sqlite"}
	rows := []any{&models.Record{Did: did, Nsid: "a.b.c", Rkey: "old"}, &blob}
	for i := range oldBlockCount {
		rows = append(rows, &models.Block{Did: did, Cid: fmt.Appendf(nil, "old %d", i), Rev: "1", Value: []byte("x")})
	}
	for _, row := range rows {
		if err := s.db.Create(t.Context(), row, nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := s.db.Exec(t.Context(), "INSERT INTO blob_parts (blob_id, idx, data) VALUES (?, 0, ?)", nil, blob.ID, []byte("x")).Error; err != nil {
		t.Fatal(err)
	}
}

// newDeletionWorld is a signupWorld with the pool of a real server, in which a deletion's
// answer comes soon.
func newDeletionWorld(t *testing.T) *signupWorld {
	t.Helper()
	old := deletionAnswerWait
	deletionAnswerWait = 100 * time.Millisecond
	t.Cleanup(func() { deletionAnswerWait = old })
	mdb := signupDBs(t, "sqlite")()
	pool := db.NewSQLitePool(mdb.pool)
	mdb.gdb.ConnPool, mdb.gdb.Statement.ConnPool = pool, pool
	w := newSignupWorld(t, mdb, "brought")
	t.Cleanup(w.stopRelay)
	return w
}

// deletionsDone returns once no deletion is going on.
func deletionsDone(t *testing.T, s *Server) {
	t.Helper()
	release, err := s.accountDeletions.turn.lock(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	release()
}

// TestAccountReturnsDuringItsDeletion: what a deleted account left can take hours to
// remove. From the answer on it is gone for everybody all the same: its handle and email
// are free, and the relays know. If its DID comes back, nothing of the old account shows up
// in the new one, and nothing of the new one is removed.
func TestAccountReturnsDuringItsDeletion(t *testing.T) {
	const otherDid = "did:plc:otheraccountotheraccount"
	for _, by := range []string{"its owner", "the operator"} {
		t.Run("deleted by "+by, func(t *testing.T) {
			w := newDeletionWorld(t)
			ctx := context.Background()
			did, failure := w.signUp(ctx, nil)
			if failure != "" {
				t.Fatal(failure)
			}
			leaveMuch(t, w.s, did)
			leaveMuch(t, w.s, otherDid)
			end := longWAL(t, w.s)

			if by == "its owner" {
				if err := w.s.db.Client().Model(&models.Repo{}).Where("did = ?", did).Updates(map[string]any{
					"account_delete_code": "CONFIRM", "account_delete_code_expires_at": time.Now().Add(time.Hour),
				}).Error; err != nil {
					t.Fatal(err)
				}
				if code, res := w.post(ctx, "com.atproto.server.deleteAccount", "", map[string]string{"did": did, "password": signupPassword, "token": "CONFIRM"}); code != 200 || res != nil {
					t.Fatalf("deleteAccount: %d %v, want an empty 200", code, res)
				}
			} else if code, body := w.admin("com.atproto.admin.deleteAccount", map[string]string{"did": did}); code != 200 || body != "" {
				t.Fatalf("deleteAccount: %d %s, want an empty 200", code, body)
			}
			left := func() int { return w.count("blocks", "did = ? AND rev = '1'", did) }
			if n := left(); n < oldBlockCount-10 {
				t.Fatalf("setup: only %d of %d blocks are left, so nothing is going on", n, oldBlockCount)
			}
			if got := w.storedEvents(); !slices.Equal(got, []string{firehose.TypeAccount}) {
				t.Errorf("the events are %v, want the deletion's", got)
			}
			if code, body := w.get("com.atproto.sync.getRepo?did="+did, ""); code != 400 {
				t.Errorf("getRepo of the deleted account: %d %s", code, body)
			}

			w.kind = "new"
			if _, failure := w.signUp(ctx, nil); failure != "" {
				t.Errorf("a new account with its handle and email: %s", failure)
			}
			w.kind = "brought"
			w.reserveBroughtKeys()
			back := make(chan string, 1)
			go func() {
				_, failure := w.signUp(ctx, map[string]any{"handle": "back.pds.test", "email": "back@test.invalid"})
				back <- failure
			}()
			select {
			case failure := <-back:
				t.Errorf("the DID came back while %d of its old blocks were there: %q", left(), failure)
			case <-time.After(300 * time.Millisecond):
			}
			end()
			if failure := <-back; failure != "" {
				t.Fatalf("coming back: %s", failure)
			}
			if a, b := w.count("blocks", "did = ?", did), left(); a != 2 || b != 0 {
				t.Errorf("the new account has %d blocks, %d of them old; want its commit and tree", a, b)
			}

			_, res := w.post(ctx, "com.atproto.server.createSession", "", map[string]string{"identifier": did, "password": signupPassword})
			token, _ := res["accessJwt"].(string)
			r := httptest.NewRequest("POST", "/xrpc/com.atproto.repo.importRepo", bytes.NewReader(importBody(t, did, "imported")))
			r.Header.Set("Content-Type", "application/vnd.ipld.car")
			r.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			if w.s.echo.ServeHTTP(rec, r); rec.Code != 200 {
				t.Fatalf("importRepo: %d %s", rec.Code, rec.Body)
			}
			blocks := w.count("blocks", "did = ?", did)
			if err := w.s.finishAccountDeletions(ctx); err != nil {
				t.Error(err)
			}
			deletionsDone(t, w.s)
			if n := w.count("blocks", "did = ?", did); n != blocks || n < 3 {
				t.Errorf("the new account has %d blocks, and had %d after its import", n, blocks)
			}
			if code, body := w.get("com.atproto.server.checkAccountStatus", token); code != 200 || !strings.Contains(body, `"indexedRecords":1,`) {
				t.Errorf("checkAccountStatus: %d %s, want the imported record alone", code, body)
			}
			if err := w.s.removeDeletedEvents(ctx); err != nil {
				t.Error(err)
			}
			for table, want := range map[string]int{"records": 1, "blobs": 0, "account_deletions": 0} {
				if n := w.count(table, "did = ?", did); n != want {
					t.Errorf("%s has %d rows of the new account, want %d", table, n, want)
				}
			}
			if a, b, c := w.count("blocks", "did = ?", otherDid), w.count("blobs", "did = ?", otherDid), w.count("blob_parts", "true"); a != oldBlockCount || b != 1 || c != 1 {
				t.Errorf("another account has %d blocks and %d blobs in %d parts left, want all", a, b, c)
			}
			if got := eventTypesFor(t, w.s, did); !slices.Equal(got, []string{firehose.TypeAccount}) {
				t.Errorf("the account's events are %v, want one deletion", got)
			}
		})
	}
}

// TestAccountReturnsTooSoon: what an account left can take longer to remove than any client
// waits. Then it hears that, and can come back later with all it had: the invite code, the
// keys reserved for it, and its handle.
func TestAccountReturnsTooSoon(t *testing.T) {
	old := returnWait
	returnWait = 400 * time.Millisecond
	t.Cleanup(func() { returnWait = old })
	for _, how := range []string{"while it goes on", "before its turn", "after a restart"} {
		t.Run(how, func(t *testing.T) {
			w := newDeletionWorld(t)
			ctx := context.Background()
			leaveMuch(t, w.s, broughtDid)
			end := longWAL(t, w.s)
			release := func() {}
			switch how {
			case "before its turn":
				release, _ = w.s.accountDeletions.turn.lock(ctx, "")
				fallthrough
			case "while it goes on":
				if err := w.s.deleteAccount(ctx, broughtDid, nil); err != nil {
					t.Fatal(err)
				}
				w.reserveBroughtKeys() // a deletion takes them too
			case "after a restart":
				if err := w.s.db.Create(ctx, &models.AccountDeletion{Did: broughtDid}, nil).Error; err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				start := time.Now()
				_, failure := w.signUp(ctx, nil)
				if want := "503 This account's old data on this server is still being removed. Try again in a few minutes."; failure != want {
					t.Errorf("%q, want %q", failure, want)
				}
				if took := time.Since(start); took < returnWait || took > returnWait+5*time.Second {
					t.Errorf("answered after %v, want %v", took, returnWait)
				}
			}
			// Nor does it wait for a client that has left.
			gone, leave := context.WithTimeout(ctx, returnWait/4)
			start := time.Now()
			if did, failure := w.signUp(gone, nil); did != "" || strings.HasPrefix(failure, "503") {
				t.Errorf("a client that left: %s, %s", did, failure)
			}
			leave()
			if took := time.Since(start); took >= returnWait {
				t.Errorf("waited %v for a client that left after %v", took, returnWait/4)
			}
			if err := gone.Err(); err != context.DeadlineExceeded {
				t.Errorf("the client left with %v", err)
			}
			if n := w.s.inviteRemaining(t, signupInvite); n != 3 {
				t.Errorf("%d uses of the invite code are left, want all 3", n)
			}
			if n := w.count("reserved_keys", "true") + w.count("reserved_kem_keys", "true"); n != 2 {
				t.Errorf("%d of the 2 reserved keys are left", n)
			}
			if a, b := w.count("repos", "true"), w.count("actors", "true"); a+b != 0 {
				t.Errorf("%d accounts and %d handles are stored", a, b)
			}
			release()
			end()
			returnWait = 30 * time.Second
			defer func() { returnWait = 400 * time.Millisecond }()
			if _, failure := w.signUp(ctx, nil); failure != "" {
				t.Errorf("coming back later: %s", failure)
			}
			deletionsDone(t, w.s)
			if n := w.count("blocks", "did = ?", broughtDid); n != 2 {
				t.Errorf("the new account has %d blocks, want its commit and tree", n)
			}
		})
	}
}

// TestDeletionDuringASignup: createAccount removes what the DID's last account left, and
// stores the new one later. If the DID is deleted in between, which an operator can do
// without an account, the new one is there whole or not at all. It lost its blocks, with
// the old ones.
func TestDeletionDuringASignup(t *testing.T) {
	w := newDeletionWorld(t)
	leaveMuch(t, w.s, broughtDid)
	end := longWAL(t, w.s)
	deleted := make(chan error, 1)
	hooked := false
	if err := watched(w.mdb.gdb).Callback().Query().After("gorm:query").Register("test:delete", func(tx *gorm.DB) {
		if hooked || !strings.Contains(strings.NewReplacer("`", "", `"`, "").Replace(tx.Statement.SQL.String()), "repos.email = ") {
			return
		}
		hooked = true
		go func() { deleted <- w.s.deleteAccount(context.Background(), broughtDid, nil) }()
		time.Sleep(300 * time.Millisecond)
		time.AfterFunc(300*time.Millisecond, end)
	}); err != nil {
		t.Fatal(err)
	}
	if _, failure := w.signUp(t.Context(), nil); failure != "" || !hooked {
		t.Fatalf("signing up: %q, and the DID was deleted meanwhile: %v", failure, hooked)
	}
	if err := <-deleted; err != nil {
		t.Fatal(err)
	}
	eventually(t, "the deletion ends", func() bool { return w.count("account_deletions", "NOT events_only") == 0 })
	deletionsDone(t, w.s)
	repos, actors := w.count("repos", "did = ?", broughtDid), w.count("actors", "did = ?", broughtDid)
	if n := w.count("blocks", "did = ?", broughtDid); actors != repos || n != 2*repos {
		t.Errorf("%d accounts with %d handles and %d blocks, want an account with its commit and tree, or nothing", repos, actors, n)
	}
}

// TestDeletionsInTurn: what several accounts left is removed for one after the other. Who
// comes later isn't kept waiting for an answer, and neither is a DID that comes back.
func TestDeletionsInTurn(t *testing.T) {
	old := deletionAnswerWait
	deletionAnswerWait = time.Second
	t.Cleanup(func() { deletionAnswerWait = old })
	s := newTestServer(t)
	var log bytes.Buffer
	a, b := s.createTestAccount(t, "alice.pds.test"), s.createTestAccount(t, "bob.pds.test")
	leaveMuch(t, s, a.Did)
	leaveMuch(t, s, b.Did)
	end := longWAL(t, s)
	s.logger = slog.New(slog.NewTextHandler(&log, nil))
	for i, acct := range []*testAccount{a, b} {
		start := time.Now()
		if err := s.deleteAccount(t.Context(), acct.Did, nil); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); (took < deletionAnswerWait) != (i == 1) {
			t.Errorf("deletion %d answered after %v, want the first to wait %v and the second not at all", i+1, took, deletionAnswerWait)
		}
	}
	if left := countWhere(t, s, "blocks", "did = ?", b.Did); left != oldBlockCount {
		t.Errorf("%d of %d blocks of the second account are left while the first has its turn", left, oldBlockCount)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.lockRepoWrite(b.Did)()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the second account's DID can't come back before its turn")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := s.finishAccountDeletions(ctx); err == nil {
		t.Error("the routine did not wait for its turn")
	}
	end()
	eventually(t, "both are done", func() bool { return countWhere(t, s, "account_deletions", "NOT events_only") == 0 })
	deletionsDone(t, s)
	if n := countWhere(t, s, "blocks", "true"); n != 0 {
		t.Errorf("%d blocks are left", n)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		if strings.Contains(line, "what a deleted account left") {
			got = append(got, line[strings.Index(line, "msg="):])
		}
	}
	if len(got) != 4 {
		t.Fatalf("logged %q, want a beginning and an end for each", got)
	}
	for i, acct := range []*testAccount{a, b} {
		if first := got[2*i]; first != `msg="removing what a deleted account left" did=`+acct.Did {
			t.Errorf("logged %s", first)
		}
		if last := got[2*i+1]; !strings.HasPrefix(last, fmt.Sprintf(`msg="removed what a deleted account left" did=%s blocks=%d duration=`, acct.Did, oldBlockCount)) {
			t.Errorf("logged %s", last)
		}
	}
}

// A stop is no failure. The routine's next turn may be due when the server stops in the
// middle of a long deletion, and a query after that would be logged as an error.
func TestAccountDeletionRoutineStops(t *testing.T) {
	s := newTestServer(t)
	queries := 0
	if err := s.db.Client().Callback().Query().Before("gorm:query").Register("test:count", func(*gorm.DB) { queries++ }); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.accountDeletionRoutine(ctx)
	if queries != 0 {
		t.Errorf("%d queries after the stop", queries)
	}
}

// TestServeStopsDuringADeletion: a stop doesn't wait for the rest of a large deletion, but
// for the step that is going on, and is no failure. The next start does the rest.
func TestServeStopsDuringADeletion(t *testing.T) {
	for _, begun := range []string{"it is going on", "it waits for its turn"} {
		t.Run(begun, func(t *testing.T) {
			old := deletionAnswerWait
			deletionAnswerWait = 100 * time.Millisecond
			t.Cleanup(func() { deletionAnswerWait = old })
			s := newTestServer(t)
			s.evtman = s.newTestEvtman(t)
			var log lockedBuffer
			s.logger = slog.New(slog.NewTextHandler(&log, nil))
			a := s.createTestAccount(t, "alice.pds.test")
			leaveMuch(t, s, a.Did)
			// The deletion never gets to its end.
			raw := s.db.Client().Callback().Raw()
			if err := raw.Before("gorm:raw").Register("test:slow", func(tx *gorm.DB) {
				if strings.HasPrefix(tx.Statement.SQL.String(), "DELETE FROM blocks") {
					time.Sleep(50 * time.Millisecond)
				}
			}); err != nil {
				t.Fatal(err)
			}
			batch := accountDeletionBatch
			accountDeletionBatch = 1
			defer func() { accountDeletionBatch = batch }()

			s.echo = echo.New()
			s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			served := make(chan error, 1)
			go func() { served <- s.Serve(ctx) }()
			waitForStatus(t, "http://"+s.httpd.Addr+"/xrpc/_health", nil)

			release := func() {}
			if begun == "it waits for its turn" {
				var err error
				if release, err = s.accountDeletions.turn.lock(ctx, ""); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.deleteAccount(ctx, a.Did, nil); err != nil {
				t.Fatal(err)
			}
			stop()
			select {
			case err := <-served:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(shutdownGracePeriod + 5*time.Second):
				t.Fatal("the server doesn't stop")
			}
			left := countWhere(t, s, "blocks", "did = ?", a.Did)
			if left < oldBlockCount/2 {
				t.Errorf("%d blocks are left: the stop waited for the deletion", left)
			}
			time.Sleep(300 * time.Millisecond)
			if n := countWhere(t, s, "blocks", "did = ?", a.Did); n != left {
				t.Errorf("%d blocks were removed after the server had stopped", left-n)
			}
			if got := log.String(); strings.Contains(got, "level=ERROR") {
				t.Errorf("logged an error: %s", got)
			}
			if err := raw.Remove("test:slow"); err != nil {
				t.Fatal(err)
			}
			accountDeletionBatch = batch
			release()
			if err := s.finishAccountDeletions(t.Context()); err != nil {
				t.Fatal(err)
			}
			if n := countWhere(t, s, "blocks", "did = ?", a.Did); n != 0 {
				t.Errorf("%d blocks are left after the next start", n)
			}
		})
	}
}
