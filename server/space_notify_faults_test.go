package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/haileyok/cocoon/models"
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
	cb := watched(s.db.Client()).Callback()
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

// A delivery that runs until its deadline leaves no time to queue the retry
// with, and a slow DID lookup followed by a slow host does.
func TestSpaceNotificationIsQueuedAfterItsDeadline(t *testing.T) {
	n := newNotifNet(t)
	n.pds1.s.spaceHTTP = &http.Client{Transport: backupTransport(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	commit := makeNotifCommit()
	body, ok := n.notifyBody(n.spaceURI, n.writer.did, commit)
	if !ok {
		t.Fatal("could not build the notification body")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := n.pds1.s.notifyAndQueue(ctx, body); err != nil {
		t.Error(err)
	}
	if row := notifRetryRow(t, n); row.RepoRev != commit.rev {
		t.Fatalf("queued %+v, want %s", row, commit.rev)
	}
}

// A pass that can't write down what came of a retry must not try it again and
// again: the database may stay full for a while.
func TestSpaceRetryPassEndsWhenTheDatabaseIsFull(t *testing.T) {
	writesRetries := func(db *gorm.DB) bool {
		switch db.Statement.Table {
		case "space_notification_retries", "space_syncer_notification_retries":
			// Reads still work.
			return db.Statement.Dest == nil || !strings.HasPrefix(fmt.Sprintf("%T", db.Statement.Dest), "*[]")
		}
		return false
	}
	for _, tc := range []struct {
		name   string
		status int
	}{{"failing again", 503}, {"succeeding", 200}} {
		t.Run(tc.name, func(t *testing.T) {
			n := newNotifNet(t)
			syncer := newNotifSyncer(n.net)
			syncer.setRespond(func(*http.Request, mockCall) (int, any) { return tc.status, map[string]any{} })
			notifPutRegistration(t, n.pds1, n.localSpace, syncer.url, "token", time.Now().Add(-time.Minute))
			n.setResponse(503, "")
			n.notifyNow(t, n.spaceURI, n.writer.did, makeNotifCommit())
			n.setResponse(tc.status, "")
			n.pds1.s.queueSyncerNotice(context.Background(), n.localSpace, syncer.url, "token", syncerNotice{expiredAt: nextTID("")})
			notifMakeDue(t, n)
			if err := n.pds1.s.db.Client().Model(&models.SpaceSyncerNotificationRetry{}).Where("1 = 1").Update("retry_at", 0).Error; err != nil {
				t.Fatal(err)
			}

			restore := failStatements(t, n.pds1.s, writesRetries)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			n.pds1.s.retrySpaceNotifications(ctx)
			restore()
			if ctx.Err() != nil {
				t.Error("the pass did not end by itself")
			}
			if calls := len(n.host.callsTo(lxmNotifyRepoUpdate)); calls != 2 {
				t.Errorf("the authority was notified %d times, want the first attempt and one retry", calls)
			}
			if calls := len(syncer.callsTo(lxmNotifySpaceUpdate)); calls != 1 {
				t.Errorf("the syncer was notified %d times, want 1", calls)
			}
			// Both are tried again once the database can be written.
			if a, b := notifRetryRows(t, n), notifSyncerRetries(t, n.pds1); len(a) != 1 || len(b) != 1 {
				t.Errorf("%d and %d retries are left, want 1 and 1", len(a), len(b))
			}
		})
	}
}

// Hosts that never answer must not hold up the retries to the others, so a
// pass sends them at the same time.
func TestSpaceRetriesDontWaitForEachOther(t *testing.T) {
	n := newNotifNet(t)
	const each = 8
	past := time.Now().Add(-time.Minute).UnixMilli()
	for i := range each {
		commit := makeNotifCommit()
		writer := models.SpaceNotificationRetry{
			Repo: n.writer.did, Space: fmt.Sprintf("%s-%d", n.spaceURI, i), RepoRev: commit.rev, Data: notifDigest(t, commit),
			Attempts: 1, RetryAt: past, ExpiresAt: time.Now().Add(time.Hour).UnixMilli(),
		}
		endpoint := fmt.Sprintf("https://syncer-%d.example", i)
		notifPutRegistration(t, n.pds1, n.localSpace, endpoint, "token", time.Now().Add(-time.Minute))
		n.pds1.s.queueSyncerNotice(context.Background(), n.localSpace, endpoint, "token", syncerNotice{expiredAt: nextTID("")})
		if err := n.pds1.s.db.Client().Create(&writer).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := n.pds1.s.db.Client().Model(&models.SpaceSyncerNotificationRetry{}).Where("1 = 1").Update("retry_at", past).Error; err != nil {
		t.Fatal(err)
	}
	// No host answers until every one of them has been asked.
	var asked atomic.Int32
	all := make(chan struct{})
	n.pds1.s.spaceHTTP = &http.Client{Transport: backupTransport(func(r *http.Request) (*http.Response, error) {
		if asked.Add(1) == 2*each {
			close(all)
		}
		select {
		case <-all:
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
		case <-time.After(3 * time.Second):
			return nil, errors.New("timed out")
		}
	})}
	n.retryPass(t)
	if got := asked.Load(); got != 2*each {
		t.Errorf("%d hosts were asked, want %d", got, 2*each)
	}
	if a, b := notifRetryRows(t, n), notifSyncerRetries(t, n.pds1); len(a) != 0 || len(b) != 0 {
		t.Fatalf("%d notifications and %d notices waited for another host", len(a), len(b))
	}
}

// An update reaches every syncer of a space, however many of the others never
// answer.
func TestSpaceUpdateReachesSyncersAfterManyDeadOnes(t *testing.T) {
	pds := newSpaceNet(t).newPDS()
	s, sp := pds.s, createSpace(t, pds.createActor("alice"), spaceOpts{})
	// Every slot is taken three times over, for ten seconds each.
	const dead = 3 * syncerNotifyConcurrency
	for i := range dead {
		notifPutRegistration(t, pds, sp, fmt.Sprintf("https://dead-%03d.example", i), "token", time.Now().Add(time.Hour))
	}
	notifPutRegistration(t, pds, sp, "https://live.example", "token", time.Now().Add(time.Hour))
	synctest.Test(t, func(t *testing.T) {
		var live, failed atomic.Int32
		s.spaceHTTP = &http.Client{Transport: backupTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "live.example" && r.Context().Err() == nil {
				live.Add(1)
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
			}
			<-r.Context().Done()
			failed.Add(1)
			return nil, r.Context().Err()
		})}
		s.forwardSpaceUpdate(notifMustParseRef(t, sp), map[string]any{"$type": typeRepoRemoved, "repo": "did:plc:gone"}, nextTID(""))
		s.spaceJobs.wg.Wait()
		if failed.Load() != dead || live.Load() != 1 {
			t.Errorf("%d dead endpoints tried, want %d; the live one was sent %d updates, want 1", failed.Load(), dead, live.Load())
		}
	})
}
