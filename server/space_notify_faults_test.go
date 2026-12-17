package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"gorm.io/gorm"
)

// failStatements makes statements on s's database fail while match holds for
// one, until the returned func is called. A statement built by hand is matched
// by its SQL, any other by its table.
func failStatements(t *testing.T, s *Server, match func(*gorm.DB) bool) func() {
	t.Helper()
	fail := func(db *gorm.DB) {
		if match(db) {
			_ = db.AddError(errors.New("database or disk is full"))
		}
	}
	cb := s.db.Client().Callback()
	const name = "test:fail"
	if err := errors.Join(
		cb.Row().Before("gorm:row").Register(name, fail),
		cb.Query().Before("gorm:query").Register(name, fail),
		cb.Update().Before("gorm:update").Register(name, fail),
		cb.Delete().Before("gorm:delete").Register(name, fail),
	); err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func() {
		if restored {
			return
		}
		restored = true
		if err := errors.Join(cb.Row().Remove(name), cb.Query().Remove(name), cb.Update().Remove(name), cb.Delete().Remove(name)); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(restore)
	return restore
}

// readsAccount matches the read of one account.
func readsAccount(did string) func(*gorm.DB) bool {
	return func(db *gorm.DB) bool {
		return strings.Contains(db.Statement.SQL.String(), "FROM repos r") &&
			len(db.Statement.Vars) == 1 && db.Statement.Vars[0] == did
	}
}

// An account that can't be read right now may well exist, so its notification
// stays queued until it can be.
func TestSpaceNotificationSurvivesAFailedAccountRead(t *testing.T) {
	t.Run("of the writer, when its retry is due", func(t *testing.T) {
		n := newNotifNet(t)
		n.setResponse(503, "")
		commit := makeNotifCommit()
		n.notifyNow(t, n.spaceURI, n.writer.did, commit)
		n.setResponse(200, "")
		notifMakeDue(t, n)
		restore := failStatements(t, n.pds1.s, readsAccount(n.writer.did))
		n.retryPass(t)
		restore()
		if row := notifRetryRow(t, n); row.RepoRev != commit.rev || row.Attempts != 2 {
			t.Fatalf("row %+v, want %s after a second attempt", row, commit.rev)
		}
		notifMakeDue(t, n)
		n.retryPass(t)
		if calls := n.host.callsTo(lxmNotifyRepoUpdate); len(calls) != 2 {
			t.Fatalf("%d notifyRepoUpdate calls, want 2", len(calls))
		}
		if rows := notifRetryRows(t, n); len(rows) != 0 {
			t.Fatalf("the delivered notification is still queued: %+v", rows)
		}
	})
	t.Run("of the authority", func(t *testing.T) {
		n := newNotifNet(t)
		sp := createSpace(t, n.writer, spaceOpts{members: []*actor{n.outsider}})
		// Were the authority taken for an account elsewhere, its DID document
		// would say where to send the notification.
		sent := make(chan string, 8)
		n.pds1.s.spaceHTTP = &http.Client{Transport: backupTransport(func(r *http.Request) (*http.Response, error) {
			sent <- r.URL.String()
			return nil, fmt.Errorf("unexpected request to %s", r.URL)
		})}
		commit := makeNotifCommit()
		restore := failStatements(t, n.pds1.s, readsAccount(n.writer.did))
		n.notifyNow(t, sp, n.outsider.did, commit)
		restore()
		if len(sent) != 0 {
			t.Errorf("sent the notification to %s", <-sent)
		}
		if row := notifRetryRow(t, n); row.RepoRev != commit.rev {
			t.Fatalf("queued %+v, want %s", row, commit.rev)
		}
		notifMakeDue(t, n)
		n.retryPass(t)
		if rows := notifRetryRows(t, n); len(rows) != 0 {
			t.Fatalf("the notification is still queued: %+v", rows)
		}
		writers, err := n.pds1.s.spaceStore(nil, n.writer.did).listWriters(sp, 10, "")
		if err != nil || len(writers) != 1 || writers[0].RepoRev != commit.rev {
			t.Fatalf("writers %+v, %v; want the repo at %s", writers, err, commit.rev)
		}
	})
}
