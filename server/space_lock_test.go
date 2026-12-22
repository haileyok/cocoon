package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/models"
)

// Nothing slow may run while an account's write lock is held or a database
// transaction is open. The lock serializes everything the account does (public
// posts, uploads, an admin takedown), and on SQLite a transaction that writes
// holds up every account. A space's authority and managing app are chosen by
// users, so one that answers slowly must hold up only the request that asks it.

// postPublic writes a public post.
func postPublic(a *actor) xres {
	return a.post("com.atproto.repo.createRecord", map[string]any{
		"repo": a.did, "collection": "app.bsky.feed.post",
		"record": map[string]any{"$type": "app.bsky.feed.post", "text": "hi", "createdAt": "2026-01-01T00:00:00Z"},
	})
}

// holdRequests makes a mock service leave every request matching lxm
// unanswered until release is called. Each is reported on arrived first.
func holdRequests(m *mockService, lxm string) (arrived chan mockCall, release func()) {
	arrived = make(chan mockCall, 16)
	held := make(chan struct{})
	release = sync.OnceFunc(func() { close(held) })
	m.t.Cleanup(release)
	m.setRespond(func(_ *http.Request, c mockCall) (int, any) {
		if c.lxm == lxm {
			arrived <- c
			<-held
		}
		return 200, map[string]any{"read": true, "write": true}
	})
	return arrived, release
}

// finishesWhileHeld runs fn and fails if it has not finished within five seconds, half
// of the shortest deadline of any request a space method makes. It says what everything
// waits for then, as a busy machine alone has taken more than a second.
func finishesWhileHeld(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		stacks := make([]byte, 1<<20)
		t.Fatalf("%s waits for what is held\n%s", what, stacks[:runtime.Stack(stacks, true)])
	}
}

func awaitCall(t *testing.T, arrived chan mockCall) {
	t.Helper()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the space host was never asked")
	}
}

// An authority that never answers holds up the write that notifies it and
// nothing else the account does.
func TestDeadSpaceAuthorityHoldsUpNothingElse(t *testing.T) {
	n := newSpaceNet(t)
	pds := n.newPDS()
	alice := pds.createActor("alice")
	host := n.newMockService("atproto_pds", nil)
	sp := "at:space/" + host.did + "/" + testSpaceType + "/dead"
	mustOK(t, doWrite(alice, sp, writeOpts{rkey: "first"}))

	arrived, release := holdRequests(host, lxmNotifyRepoUpdate)
	written := make(chan xres, 1)
	go func() { written <- doWrite(alice, sp, writeOpts{rkey: "held"}) }()
	awaitCall(t, arrived)

	finishesWhileHeld(t, "a public post", func() {
		if r := postPublic(alice); r.status != 200 {
			t.Errorf("public post: %d %s", r.status, r.raw)
		}
	})
	finishesWhileHeld(t, "an admin takedown", func() {
		if err := pds.s.setRepoTakedown(context.Background(), alice.did, true, nil); err != nil {
			t.Error(err)
		}
	})
	select {
	case r := <-written:
		t.Fatalf("the held write answered before its authority did: %d %s", r.status, r.raw)
	default:
	}
	release()
	mustOK(t, <-written)
}

// A second space write beside a held one reaches the authority at once, rather
// than queueing behind the first one's notification.
func TestSpaceWritesBesideADeadAuthority(t *testing.T) {
	n := newSpaceNet(t)
	pds := n.newPDS()
	alice := pds.createActor("alice")
	host := n.newMockService("atproto_pds", nil)
	sp := "at:space/" + host.did + "/" + testSpaceType + "/dead"
	arrived, release := holdRequests(host, lxmNotifyRepoUpdate)
	var wg sync.WaitGroup
	for i := range 3 {
		wg.Go(func() {
			if r := doWrite(alice, sp, writeOpts{rkey: fmt.Sprint("r", i)}); r.status != 200 {
				t.Errorf("space write: %d %s", r.status, r.raw)
			}
		})
	}
	for range 3 {
		awaitCall(t, arrived)
	}
	release()
	wg.Wait()
}

// The same for a managed space on this server, whose managing app decides
// whether the write is recorded.
func TestSlowManagingAppHoldsUpNothingElse(t *testing.T) {
	n := newSpaceNet(t)
	pds := n.newPDS()
	alice, owner := pds.createActor("alice"), pds.createActor("owner")
	app := n.newMockService("space_app", nil)
	sp := createSpace(t, owner, spaceOpts{policy: managedPolicy(app.serviceRef(), nil)})

	arrived, release := holdRequests(app, lxmCheckAccess)
	written := make(chan xres, 1)
	go func() { written <- doWrite(alice, sp, writeOpts{rkey: "held"}) }()
	awaitCall(t, arrived)
	for _, a := range []*actor{alice, owner} {
		finishesWhileHeld(t, a.name+"'s public post", func() {
			if r := postPublic(a); r.status != 200 {
				t.Errorf("public post: %d %s", r.status, r.raw)
			}
		})
	}
	release()
	mustOK(t, <-written)
}

// lockWatch reports any request sent by something that holds an account's write
// lock or a database connection. It keeps the request waiting until both are
// free: one its sender holds never is, and one that other work holds soon is.
type lockWatch struct {
	t    *testing.T
	next http.RoundTripper
	n    *spaceNet

	mu   sync.Mutex
	seen map[string]int
}

func (w *lockWatch) RoundTrip(r *http.Request) (*http.Response, error) {
	what := r.Method + " " + r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	w.mu.Lock()
	w.seen[what]++
	w.mu.Unlock()
	var held string
	for deadline := time.Now().Add(500 * time.Millisecond); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if held = w.held(); held == "" {
			return w.next.RoundTrip(r)
		}
	}
	w.t.Errorf("%s sent while holding %s", what, held)
	return w.next.RoundTrip(r)
}

func (w *lockWatch) held() string {
	for _, p := range w.n.pdses {
		for _, did := range p.s.repoWriteLocks.keys() {
			if p.s.repoWriteLocks.locked(did) {
				return "the write lock of " + did
			}
		}
		if db, err := p.s.db.Client().DB(); err != nil || db.Stats().InUse > 0 {
			return "a database connection"
		}
	}
	return ""
}

// No space method sends a request, or resolves a DID, under the write lock or
// inside a transaction.
func TestSpaceRequestsAreSentUnlocked(t *testing.T) {
	n := newSpaceNet(t)
	pds1, pds2 := n.newPDS(), n.newPDS()
	alice, bob := pds1.createActor("alice"), pds2.createActor("bob")
	app := n.newMockService("space_app", func(_ *http.Request, _ mockCall) (int, any) {
		return 200, map[string]any{"read": true, "write": true}
	})
	syncer := newNotifSyncer(n)
	// The test's own requests and the mock parties use n.http, so only what
	// the servers send is watched.
	w := &lockWatch{t: t, next: n.dir, n: n, seen: map[string]int{}}
	for _, p := range n.pdses {
		p.s.spaceHTTP = &http.Client{Transport: w, Timeout: 10 * time.Second}
		p.s.passport = identity.NewPassport(&http.Client{Transport: w}, noCache{}, identity.WithPlcURL(n.dir.srv.URL))
	}
	step := func(what string, r xres) {
		t.Helper()
		if r.status != 200 {
			t.Fatalf("%s: %d %s", what, r.status, r.raw)
		}
		n.waitSpaceJobs()
	}

	for i, policy := range []map[string]any{
		memberPolicy(map[string]any{"publishPolicy": true, "publishMembers": true}),
		managedPolicy(app.serviceRef(), map[string]any{"publishPolicy": true}),
	} {
		sp := createSpace(t, alice, spaceOpts{skey: fmt.Sprint("watched-", i), policy: policy})
		n.waitSpaceJobs()
		if i == 0 {
			step("putMembers", putMemberRes(alice, sp, bob, true, true))
		}
		credentialWithNotify(t, bob, pds1, sp, syncer.reg(fmt.Sprint("t", i)))
		n.waitSpaceJobs()
		for _, a := range []*actor{alice, bob} {
			step("createRecord", doWrite(a, sp, writeOpts{rkey: "a"}))
			step("putRecord", doPut(a, sp, writeOpts{rkey: "a", text: "again"}))
			step("applyWrites", a.post("com.atproto.space.applyWrites", map[string]any{"space": sp, "repo": a.did, "writes": []any{
				map[string]any{"$type": "com.atproto.space.applyWrites#create", "collection": testCollection, "rkey": "b", "value": testRecord(testCollection, "")},
			}}))
			step("deleteRecord", doDel(a, sp, "", "a"))
			step("clearRecords", clearRecords(a, sp))
		}
		step("updateSpace", alice.post("com.atproto.space.updateSpace", map[string]any{"space": sp, "policy": policy}))
		step("removeWriter", removeWriter(alice, sp, bob))
		if i == 0 {
			step("removeMembers", alice.post("com.atproto.memberspace.removeMembers", map[string]any{"space": sp, "dids": []string{bob.did}}))
		}
		step("deleteSpace", alice.post("com.atproto.space.deleteSpace", map[string]any{"space": sp}))
	}
	// The watch saw each kind of request the space methods send.
	for _, want := range []string{"POST " + lxmNotifyRepoUpdate, "POST " + lxmNotifySpaceUpdate, "POST " + lxmConfirmRegistration, "GET " + lxmCheckAccess, "GET " + bob.did, "GET " + app.did} {
		if w.seen[want] == 0 {
			t.Errorf("no %s was sent; saw %v", want, w.seen)
		}
	}
}

// holdFirst delays the first notifyRepoUpdate a server sends until release,
// then sends it on, or drops it if fail is set. Later ones pass at once.
type holdFirst struct {
	next    http.RoundTripper
	once    sync.Once
	arrived chan struct{}
	held    chan struct{}
	fail    bool
}

func newHoldFirst(next http.RoundTripper, fail bool) *holdFirst {
	return &holdFirst{next: next, arrived: make(chan struct{}), held: make(chan struct{}), fail: fail}
}

func (h *holdFirst) RoundTrip(r *http.Request) (*http.Response, error) {
	first := false
	if strings.HasSuffix(r.URL.Path, lxmNotifyRepoUpdate) {
		h.once.Do(func() { first = true })
	}
	if first {
		close(h.arrived)
		<-h.held
		if h.fail {
			return nil, errors.New("connection reset")
		}
	}
	return h.next.RoundTrip(r)
}

// protocolSyncer follows a space as the notifySpaceUpdate lexicon asks: it
// ignores an update at or before the revision it is at, applies the one that
// comes next, and catches up through listWriters when there is a gap.
type protocolSyncer struct {
	at        string            // spaceRev
	repos     map[string]string // repo -> repoRev
	writersAt func(cursor string) []map[string]any
}

func (p *protocolSyncer) apply(u map[string]any) {
	rev, _ := u["spaceRev"].(string)
	if rev <= p.at {
		return
	}
	if prev, _ := u["prevSpaceRev"].(string); prev != p.at {
		for _, w := range p.writersAt(p.at) {
			p.set(w)
		}
		return
	}
	p.set(u)
}

func (p *protocolSyncer) set(u map[string]any) {
	p.at = u["spaceRev"].(string)
	p.repos[u["repo"].(string)], _ = u["repoRev"].(string)
}

// Notifications are sent without the write lock, so two commits' can arrive in
// either order, or the earlier one can fail once the later one has arrived. The
// authority and its syncers must end on the newest rev every time.
func TestLateSpaceNotificationsLeaveNobodyBehind(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail bool
	}{{"the earlier notification arrives last", false}, {"the earlier notification fails last", true}} {
		t.Run(tc.name, func(t *testing.T) {
			n := newSpaceNet(t)
			pds1, pds2 := n.newPDS(), n.newPDS()
			alice, bob := pds1.createActor("alice"), pds2.createActor("bob")
			sp := createSpace(t, alice, spaceOpts{members: []*actor{bob}})
			syncer := newNotifSyncer(n)
			cred, res := credentialWithNotify(t, bob, pds1, sp, syncer.reg(""))
			listWriters := func(cursor string) []map[string]any {
				params := map[string]string{"space": sp}
				if cursor != "" {
					params["cursor"] = cursor
				}
				return mustOK(t, cred.get(t, pds1, "com.atproto.space.listWriters", params)).list("repos")
			}
			view := &protocolSyncer{at: res.str("spaceRev"), repos: map[string]string{}, writersAt: listWriters}

			hold := newHoldFirst(n.dir, tc.fail)
			release := sync.OnceFunc(func() { close(hold.held) })
			t.Cleanup(release)
			pds2.s.spaceHTTP = &http.Client{Transport: hold, Timeout: 10 * time.Second}
			first := make(chan xres, 1)
			go func() { first <- doWrite(bob, sp, writeOpts{rkey: "first"}) }()
			<-hold.arrived
			finishesWhileHeld(t, "a second write to the space", func() {
				if r := doWrite(bob, sp, writeOpts{rkey: "second"}); r.status != 200 {
					t.Errorf("second write: %d %s", r.status, r.raw)
				}
			})
			release()
			mustOK(t, <-first)
			n.waitSpaceJobs()

			newest := *repoState(t, bob, sp).Rev
			check := func(when string) {
				t.Helper()
				w := listWriters("")
				if len(w) != 1 || w[0]["repoRev"] != newest {
					t.Fatalf("%s: the authority's writer set is %v, want %s at %s", when, w, bob.did, newest)
				}
				if u := syncer.updates(); len(u) != 1 || u[0]["repoRev"] != newest {
					t.Fatalf("%s: the syncer was sent %v, want only %s", when, u, newest)
				}
			}
			check("after both writes")

			// What a failed notification left to retry is stale by now. Its
			// retry changes nothing, and is not repeated.
			retries := func() []models.SpaceNotificationRetry {
				var rows []models.SpaceNotificationRetry
				if err := pds2.s.db.Client().Find(&rows).Error; err != nil {
					t.Fatal(err)
				}
				return rows
			}
			if rows := retries(); len(rows) > 0 != tc.fail {
				t.Fatalf("queued retries: %v", rows)
			}
			if err := pds2.s.db.Client().Model(&models.SpaceNotificationRetry{}).Where("1 = 1").Update("retry_at", 0).Error; err != nil {
				t.Fatal(err)
			}
			pds2.s.retrySpaceNotifications(context.Background())
			n.waitSpaceJobs()
			check("after the retry pass")
			if rows := retries(); len(rows) != 0 {
				t.Fatalf("the stale retry is still queued: %v", rows)
			}

			// The sequence stays unbroken for the next write, and a syncer that
			// gets the two updates in the wrong order still ends on the newest.
			mustOK(t, doWrite(bob, sp, writeOpts{rkey: "third"}))
			n.waitSpaceJobs()
			updates := syncer.updates()
			if len(updates) != 2 || updates[1]["prevSpaceRev"] != updates[0]["spaceRev"] {
				t.Fatalf("the space sequence is broken: %v", updates)
			}
			view.apply(updates[1])
			view.apply(updates[0])
			if got, want := view.repos[bob.did], *repoState(t, bob, sp).Rev; got != want {
				t.Fatalf("the syncer ended on %s, want %s", got, want)
			}
		})
	}
}

// The other way round: a later notification that fails stays queued when the
// earlier one is delivered after it.
func TestDeliveredNotificationKeepsANewerRetry(t *testing.T) {
	n := newSpaceNet(t)
	pds := n.newPDS()
	bob := pds.createActor("bob")
	host := n.newMockService("atproto_pds", nil)
	sp := "at:space/" + host.did + "/" + testSpaceType + "/s"
	arrived, held := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	t.Cleanup(release)
	var calls atomic.Int32
	host.setRespond(func(*http.Request, mockCall) (int, any) {
		if calls.Add(1) == 1 {
			close(arrived)
			<-held
			return 200, map[string]any{}
		}
		return 503, map[string]any{"error": "Down"}
	})
	first := make(chan xres, 1)
	go func() { first <- doWrite(bob, sp, writeOpts{rkey: "first"}) }()
	<-arrived
	finishesWhileHeld(t, "a second write to the space", func() {
		if r := doWrite(bob, sp, writeOpts{rkey: "second"}); r.status != 200 {
			t.Errorf("second write: %d %s", r.status, r.raw)
		}
	})
	release()
	mustOK(t, <-first)
	var rows []models.SpaceNotificationRetry
	if err := pds.s.db.Client().Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if newest := *repoState(t, bob, sp).Rev; len(rows) != 1 || rows[0].RepoRev != newest {
		t.Fatalf("queued retries %v, want one at %s", rows, newest)
	}
}

// A write waits for its account's lock. If the account is taken down,
// deactivated or deleted meanwhile, the write is refused when its turn comes.
func TestSpaceWriteRechecksTheAccountUnderTheLock(t *testing.T) {
	for _, tc := range []struct {
		name, change     string
		status           int
		err              string
		refusesImportToo bool
	}{
		{"taken down", "UPDATE repos SET takedown_ref = 'x' WHERE did = ?", 401, "AccountTakedown", true},
		{"deactivated", "UPDATE repos SET deactivated = true WHERE did = ?", 401, "AccountDeactivated", false},
		{"deleted", "DELETE FROM repos WHERE did = ?", 403, "AccountNotFound", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newSpaceNet(t)
			pds := n.newPDS()
			alice := pds.createActor("alice")
			sp := createSpace(t, alice, spaceOpts{})
			mustOK(t, doWrite(alice, sp, writeOpts{rkey: "before"}))
			archive := migrationGetRepo(t, alice, sp)

			// behind runs call while the account's lock is taken, changes the
			// account, and lets call continue.
			behind := func(call func() xres) xres {
				t.Helper()
				unlock := pds.s.lockRepoWrite(alice.did)
				done := make(chan xres, 1)
				go func() { done <- call() }()
				select {
				case r := <-done:
					unlock()
					t.Fatalf("did not wait for the lock: %d %s", r.status, r.raw)
				case <-time.After(200 * time.Millisecond):
				}
				if err := pds.s.db.Client().Exec(tc.change, alice.did).Error; err != nil {
					t.Fatal(err)
				}
				unlock()
				return <-done
			}
			before := *repoState(t, alice, sp).Rev
			expectErr(t, behind(func() xres { return doWrite(alice, sp, writeOpts{rkey: "after"}) }), tc.status, tc.err)
			if after := *repoState(t, alice, sp).Rev; after != before {
				t.Fatalf("the refused write moved the repo from %s to %s", before, after)
			}
			if tc.name == "deleted" {
				return // no session is left to import with
			}
			if err := pds.s.db.Client().Exec("UPDATE repos SET takedown_ref = NULL, deactivated = false WHERE did = ?", alice.did).Error; err != nil {
				t.Fatal(err)
			}
			r := behind(func() xres { return migrationImportRepo(t, alice, archive) })
			if !tc.refusesImportToo {
				mustOK(t, r)
				return
			}
			expectErr(t, r, tc.status, tc.err)
		})
	}
}

// SQLite has one write lock for the whole server. A notification that leaves
// nothing to record doesn't wait for it.
func TestSpaceNotificationsTakeNoWriteLockForNothing(t *testing.T) {
	n := newNotifNet(t)
	syncer := newNotifSyncer(n.net)
	notifPutRegistration(t, n.pds1, n.localSpace, syncer.url, "token", time.Now().Add(time.Hour))
	body, ok := n.notifyBody(n.spaceURI, n.writer.did, makeNotifCommit())
	if !ok {
		t.Fatal("could not build the notification body")
	}
	tx := n.pds1.s.db.Client().Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	defer tx.Rollback()
	finishesWhileHeld(t, "a delivered notification", func() {
		if err := n.pds1.s.notifyAndQueue(context.Background(), body); err != nil {
			t.Error(err)
		}
	})
	finishesWhileHeld(t, "an update to syncers", func() {
		n.pds1.s.deliverSpaceUpdate(context.Background(), notifMustParseRef(t, n.localSpace), map[string]any{"$type": typeRepoRemoved, "repo": "did:plc:gone"}, nextTID(""))
	})
	if a, b := len(n.host.callsTo(lxmNotifyRepoUpdate)), len(syncer.callsTo(lxmNotifySpaceUpdate)); a != 1 || b != 1 {
		t.Errorf("%d notifications and %d updates arrived, want 1 and 1", a, b)
	}
}
