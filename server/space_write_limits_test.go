package server

import (
	"strconv"
	"testing"
	"time"
)

// With the limits on, an account has the reference's points for space writes,
// by the hour and the day.
func TestSpaceWriteLimits(t *testing.T) {
	n := newSpaceNet(t)
	pds := n.newPDS()
	pds.s.spaceWriteLimiter.enabled = true
	now := time.Now()
	pds.s.limitClock = func() time.Time { return now }
	alice, bob := pds.createActor("alice"), pds.createActor("bob")
	sp := createSpace(t, alice, spaceOpts{members: []*actor{bob}})
	spent := func() [2]int {
		l := &pds.s.spaceWriteLimiter
		l.mu.Lock()
		defer l.mu.Unlock()
		if w := l.spent[alice.did]; w != nil {
			return [2]int{w[0].points, w[1].points}
		}
		return [2]int{}
	}
	applyWrites := func(actions ...string) xres {
		var writes []map[string]any
		for i, action := range actions {
			w := map[string]any{"$type": "com.atproto.space.applyWrites#" + action, "collection": testCollection, "rkey": "batch" + strconv.Itoa(i)}
			if action != "delete" {
				w["value"] = testRecord(testCollection, "")
			}
			writes = append(writes, w)
		}
		return alice.post("com.atproto.space.applyWrites", map[string]any{"space": sp, "repo": alice.did, "writes": writes})
	}
	for _, tc := range []struct {
		name   string
		points int
		call   func() xres
	}{
		{"createSpace", 0, func() xres {
			return alice.post("com.atproto.space.createSpace", map[string]any{"spaceType": testSpaceType, "skey": "other", "policy": memberPolicy(nil)})
		}},
		{"createRecord", 3, func() xres { return doWrite(alice, sp, writeOpts{rkey: "a"}) }},
		{"putRecord", 2, func() xres { return doPut(alice, sp, writeOpts{rkey: "a"}) }},
		{"deleteRecord", 1, func() xres { return doDel(alice, sp, "", "a") }},
		{"applyWrites create and create", 6, func() xres { return applyWrites("create", "create") }},
		{"applyWrites update and delete", 3, func() xres { return applyWrites("update", "delete") }},
		{"clearRecords", 1, func() xres { return clearRecords(alice, sp) }},
		{"putMembers", 2, func() xres { return putMemberRes(alice, sp, bob, true, true) }},
		{"removeWriter", 1, func() xres { return removeWriter(alice, sp, alice) }},
		{"removeMembers of nobody", 0, func() xres {
			return alice.post("com.atproto.memberspace.removeMembers", map[string]any{"space": sp, "dids": []string{}})
		}},
		{"removeMembers", 1, func() xres {
			return alice.post("com.atproto.memberspace.removeMembers", map[string]any{"space": sp, "dids": []string{bob.did}})
		}},
	} {
		before := spent()
		res := mustOK(t, tc.call())
		want := [2]int{before[0] + tc.points, before[1] + tc.points}
		if got := spent(); got != want {
			t.Errorf("%s: spent %v, want %v", tc.name, got, want)
		}
		if left := res.header.Get("RateLimit-Remaining"); tc.points > 0 && left != strconv.Itoa(5000-want[0]) {
			t.Errorf("%s: RateLimit-Remaining %q, want %d", tc.name, left, 5000-want[0])
		}
	}

	headers := func(r xres, limit, remaining, window string, wait time.Duration) {
		t.Helper()
		for name, want := range map[string]string{
			"RateLimit-Limit": limit, "RateLimit-Remaining": remaining, "RateLimit-Policy": limit + ";w=" + window,
			"RateLimit-Reset": strconv.FormatInt(now.Add(wait).Unix(), 10),
		} {
			if got := r.header.Get(name); got != want {
				t.Errorf("%s: %q, want %q", name, got, want)
			}
		}
	}
	// The last writes of the hour, and the first that is too many.
	start := now
	now = now.Add(10 * time.Minute)
	pds.s.spaceWriteLimiter.spend(alice.did, 5000-spent()[0]-3, now)
	headers(mustOK(t, doWrite(alice, sp, writeOpts{})), "5000", "0", "3600", 50*time.Minute)
	refused := doDel(alice, sp, "", "none")
	expectErr(t, refused, 429, "RateLimitExceeded")
	headers(refused, "5000", "0", "3600", 50*time.Minute)
	if got := refused.header.Get("Retry-After"); got != "3000" {
		t.Errorf("Retry-After %q, want 3000", got)
	}
	if refused.message() != "Rate Limit Exceeded" {
		t.Errorf("message %q", refused.message())
	}
	// Others, and public writes, have budgets of their own.
	mustOK(t, doWrite(bob, sp, writeOpts{}))
	mustOK(t, alice.post("com.atproto.repo.createRecord", map[string]any{"repo": alice.did, "collection": testCollection, "record": testRecord(testCollection, "")}))

	// An hour later there is room again, until the day's points are spent.
	now = start.Add(time.Hour)
	mustOK(t, doWrite(alice, sp, writeOpts{}))
	pds.s.spaceWriteLimiter.spend(alice.did, 30000, now) // the hour's and the day's
	now = now.Add(time.Hour)
	refused = doWrite(alice, sp, writeOpts{})
	expectErr(t, refused, 429, "RateLimitExceeded")
	headers(refused, "35000", "0", "86400", 22*time.Hour)
	now = start.Add(24 * time.Hour)
	mustOK(t, doWrite(alice, sp, writeOpts{}))
}

func TestSpaceWritesAreNotLimitedByDefault(t *testing.T) {
	pds := newSpaceNet(t).newPDS()
	alice := pds.createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	res := mustOK(t, doWrite(alice, sp, writeOpts{}))
	if h := res.header.Get("RateLimit-Limit"); h != "" {
		t.Errorf("RateLimit-Limit: %q", h)
	}
}
