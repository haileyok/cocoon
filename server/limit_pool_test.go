package server

import (
	"fmt"
	"testing"
	"time"
)

var testPoolLimits = []rateLimit{{time.Minute, 1}, {time.Hour, 5}}

// A full pool admits a new key by evicting the key charged least recently;
// it never refuses a key for want of room.
func TestLimitPoolFullEvictsOldest(t *testing.T) {
	var p limitPool
	rule := limitRule{limits: testPoolLimits, maxKeys: 3}
	now := time.Now()
	for i, key := range []string{"a", "b", "c"} {
		if !p.allow(rule, key, now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("%s refused", key)
		}
	}
	if !p.allow(rule, "new", now.Add(3*time.Second)) {
		t.Fatal("a full pool refused a new key")
	}
	if p.len() != 3 {
		t.Fatalf("%d keys tracked, want 3", p.len())
	}
	// "a" was evicted, so it starts afresh; "b" and "c" keep their counts.
	if !p.allow(rule, "a", now.Add(4*time.Second)) {
		t.Fatal("the evicted key was not the oldest")
	}
	if p.allow(rule, "c", now.Add(5*time.Second)) {
		t.Fatal("a tracked key lost its count")
	}

	// Eviction goes by when a key was last charged, not when it was added:
	// "x" is added before "y" but charged again later, so "y" goes first.
	var q limitPool
	rule = limitRule{limits: testPoolLimits, maxKeys: 2}
	q.allow(rule, "x", now)
	q.allow(rule, "y", now.Add(time.Second))
	if !q.allow(rule, "x", now.Add(2*time.Minute)) {
		t.Fatal("x refused after its minute")
	}
	q.allow(rule, "z", now.Add(2*time.Minute+time.Second))
	if q.allow(rule, "x", now.Add(2*time.Minute+2*time.Second)) {
		t.Fatal("x, the key charged most recently, was evicted")
	}
	if !q.allow(rule, "y", now.Add(2*time.Minute+3*time.Second)) {
		t.Fatal("y, the key charged least recently, was not evicted")
	}
}

// With the pool full, admitting a new key costs no more than a few map and
// list operations: no scan of the pool.
func TestLimitPoolFullCostIsBounded(t *testing.T) {
	var p limitPool
	rule := limitRule{limits: testPoolLimits}
	now := time.Now()
	for i := range defaultPoolKeys {
		p.allow(rule, fmt.Sprint("fill", i), now)
	}
	const calls = 2000
	start := time.Now()
	for i := range calls {
		if !p.allow(rule, fmt.Sprint("new", i), now) {
			t.Fatal("full pool refused a new key")
		}
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("%d calls on a full pool took %v", calls, elapsed)
	}
}

// A refused event is charged to no window: one window refusing doesn't use up
// another.
func TestLimitPoolRefusalChargesNothing(t *testing.T) {
	var p limitPool
	rule := limitRule{limits: testPoolLimits}
	now := time.Now()
	if !p.allow(rule, "k", now) {
		t.Fatal("first event refused")
	}
	for range 10 {
		if p.allow(rule, "k", now) {
			t.Fatal("second event in the minute allowed")
		}
	}
	// The hour allows 5: one each minute for four more minutes.
	for i := 1; i < testPoolLimits[1].limit; i++ {
		if !p.allow(rule, "k", now.Add(time.Duration(i)*time.Minute)) {
			t.Fatalf("event %d of the hour refused: refusals were charged", i+1)
		}
	}
	if p.allow(rule, "k", now.Add(10*time.Minute)) {
		t.Fatal("sixth event of the hour allowed")
	}
}

// Peeking says what countClient would, for the host and its /48, and records
// nothing.
func TestLimitPoolPeek(t *testing.T) {
	var p limitPool
	rule := limitRule{limits: []rateLimit{{time.Minute, 2}}}
	now := time.Unix(1_700_000_000, 0)
	const ip = "2001:db8:1:1::1"
	for range 10 {
		if !p.peekClient(rule, "", ip, now).ok {
			t.Fatal("peeking used up the limit")
		}
	}
	if n := p.len(); n != 0 {
		t.Fatalf("peeking left %d keys", n)
	}
	for i := range siteLimitFactor {
		for range 2 {
			p.countClient(rule, "", fmt.Sprintf("2001:db8:1:%x::1", i+1), now)
		}
	}
	for what, ip := range map[string]string{"the host": ip, "the /48": "2001:db8:1:ff::1"} {
		peeked := p.peekClient(rule, "", ip, now)
		if counted := p.countClient(rule, "", ip, now); peeked.ok || peeked != counted {
			t.Errorf("%s is over the limit: peeked %+v, counted %+v", what, peeked, counted)
		}
	}
	if !p.peekClient(rule, "", ip, now.Add(time.Minute)).ok {
		t.Error("still refused in the next window")
	}
}

// Keys idle for longer than the longest window are dropped.
func TestLimitPoolDropsIdleKeys(t *testing.T) {
	var p limitPool
	rule := limitRule{limits: testPoolLimits}
	now := time.Now()
	for i := range 100 {
		p.allow(rule, fmt.Sprint(i), now)
	}
	p.allow(rule, "late", now.Add(2*time.Hour))
	if p.len() != 1 {
		t.Fatalf("%d keys tracked after the others went idle, want 1", p.len())
	}
}

// A call with an earlier time than the key's last charge (callers read the
// clock before taking the lock) doesn't move its last charge back, so the key
// isn't dropped as idle while its window is live.
func TestLimitPoolLastNeverMovesBack(t *testing.T) {
	var p limitPool
	rule := limitRule{limits: []rateLimit{{time.Hour, 100}}}
	now := time.Now()
	p.allow(rule, "a", now.Add(10*time.Minute))
	p.allow(rule, "a", now)
	p.allow(rule, "b", now.Add(61*time.Minute))
	if p.len() != 2 {
		t.Fatalf("%d keys tracked, want 2: a was dropped while charged 51 minutes ago", p.len())
	}
}

// A key whose windows have all finished is dropped before a live key is
// evicted, even if it was charged more recently than the live key.
func TestLimitPoolDropsFinishedKeyChargedLater(t *testing.T) {
	var p limitPool
	rule := limitRule{limits: []rateLimit{{time.Minute, 2}}, maxKeys: 2}
	t0 := time.Unix(1_700_000_000, 0)
	p.allow(rule, "early", t0)                     // window t0 to t0+60s
	p.allow(rule, "live", t0.Add(30*time.Second))  // window t0+30s to t0+90s
	p.allow(rule, "live", t0.Add(31*time.Second))  // at its limit
	p.allow(rule, "early", t0.Add(50*time.Second)) // charged last; its window still ends at t0+60s
	if !p.allow(rule, "new", t0.Add(70*time.Second)) {
		t.Fatal("new key refused")
	}
	if _, ok := p.keys.entries["early"]; ok {
		t.Error("early, whose window had finished, is still tracked")
	}
	if p.allow(rule, "live", t0.Add(71*time.Second)) {
		t.Fatal("live, at its limit, was evicted and reset while early, charged after it but finished, was kept")
	}
}

// A key that keeps sending while refused is not the one evicted, so a client
// at its limit can't wait for other traffic to reset its count.
func TestLimitPoolRefusedKeyIsNotEvictedFirst(t *testing.T) {
	var p limitPool
	rule := limitRule{limits: []rateLimit{{time.Minute, 1}}, maxKeys: 2}
	t0 := time.Unix(1_700_000_000, 0)
	p.allow(rule, "heavy", t0)
	p.allow(rule, "other", t0.Add(time.Second))
	if p.allow(rule, "heavy", t0.Add(2*time.Second)) {
		t.Fatal("heavy allowed over its limit")
	}
	if !p.allow(rule, "new", t0.Add(3*time.Second)) {
		t.Fatal("new key refused")
	}
	if p.allow(rule, "heavy", t0.Add(4*time.Second)) {
		t.Fatal("heavy, refused a second before the eviction, was evicted and its count reset")
	}
}

// With a hotAt, eviction takes the least recently used cold key, and a hot
// key only once no cold key is left. A key one short of hotAt is cold, and a
// hot key that keeps sending, even refused, is the last hot key to go.
func TestLimitPoolEvictsColdKeysFirst(t *testing.T) {
	var p limitPool
	rule := limitRule{limits: []rateLimit{{time.Hour, 4}}, maxKeys: 3, hotAt: 3}
	now := time.Unix(1_700_000_000, 0)
	charge := func(key string, n int) {
		t.Helper()
		for i := range n {
			if !p.allow(rule, key, now) {
				t.Fatalf("%s: event %d refused", key, i+1)
			}
		}
	}
	tracked := func(keys ...string) {
		t.Helper()
		for _, k := range keys {
			if _, ok := p.keys.entries[k]; !ok {
				t.Fatalf("%s was evicted; tracked: %d keys", k, len(p.keys.entries))
			}
		}
	}
	gone := func(k, why string) {
		t.Helper()
		if _, ok := p.keys.entries[k]; ok {
			t.Fatalf("%s is still tracked: %s", k, why)
		}
	}

	charge("hot", 3)  // the oldest key, and hot
	charge("warm", 2) // one short of hotAt: cold
	charge("cold", 1)
	charge("a", 1)
	gone("warm", "the least recently used cold key should go, not the older hot one")
	tracked("hot", "cold", "a")
	charge("b", 1)
	gone("cold", "the least recently used cold key should go")
	tracked("hot", "a", "b")

	// Make every key hot; the next new key then evicts a hot one, the least
	// recently used. "hot" keeps sending, refused at its limit, so it goes last.
	charge("a", 2)
	charge("b", 2)
	charge("hot", 1)
	if p.allow(rule, "hot", now) {
		t.Fatal("hot allowed over its limit")
	}
	charge("c", 1)
	gone("a", "with no cold key left, the least recently used hot key should go")
	tracked("hot", "b", "c")
}

// A client address is counted by its host and, for IPv6, by its /48, which
// gets siteLimitFactor times the limit of the rule's shortest window.
func TestLimitPoolSiteTier(t *testing.T) {
	rule := limitRule{limits: []rateLimit{{time.Minute, 2}}}
	now := time.Unix(1_700_000_000, 0)
	v6 := func(site, host int) string { return fmt.Sprintf("2001:db8:%x:%x::1", site, host) }
	siteBudget := siteLimitFactor * rule.limits[0].limit

	t.Run("a /48 gets siteLimitFactor hosts' worth", func(t *testing.T) {
		var p limitPool
		allowed := 0
		for i := range 100 {
			if p.allowClient(rule, "x-", v6(1, i), now) {
				allowed++
			}
		}
		if allowed != siteBudget {
			t.Fatalf("100 /64s of one /48 got %d requests, want %d", allowed, siteBudget)
		}
		if n := len(p.keys.entries); n != allowed {
			t.Fatalf("%d hosts tracked, want %d: refused requests added keys", n, allowed)
		}
		if !p.allowClient(rule, "x-", v6(2, 0), now) {
			t.Fatal("another /48 was limited")
		}
		if !p.allowClient(rule, "y-", v6(1, 1000), now) {
			t.Fatal("another prefix's budget was spent")
		}
		if !p.allowClient(rule, "x-", v6(1, 0), now.Add(time.Minute)) {
			t.Fatal("the /48 was still limited in the next window")
		}
	})

	t.Run("one host over its limit does not spend its /48", func(t *testing.T) {
		var p limitPool
		for i := range 50 {
			if got, want := p.allowClient(rule, "", v6(1, 0), now), i < 2; got != want {
				t.Fatalf("request %d from one host: %v, want %v", i+1, got, want)
			}
		}
		// The other hosts share what the first host's refusals didn't use.
		for i := 1; i < siteLimitFactor; i++ {
			for j := range 2 {
				if !p.allowClient(rule, "", v6(1, i), now) {
					t.Fatalf("host %d request %d refused: refusals were charged to the /48", i, j+1)
				}
			}
		}
		if p.allowClient(rule, "", v6(1, siteLimitFactor), now) {
			t.Fatal("the /48 got more than its budget")
		}
	})

	t.Run("only the shortest window applies to the /48", func(t *testing.T) {
		var p limitPool
		rule := limitRule{limits: []rateLimit{{time.Minute, 2}, {time.Hour, 3}}}
		for minute := range 3 {
			at := now.Add(time.Duration(minute) * time.Minute)
			allowed := 0
			for i := range 100 {
				if p.allowClient(rule, "", v6(1, minute*100+i), at) {
					allowed++
				}
			}
			if allowed != siteBudget {
				t.Fatalf("minute %d: 100 new /64s of one /48 got %d requests, want %d: the /48 is limited past its shortest window", minute, allowed, siteBudget)
			}
		}
		// Each host still has its hourly limit.
		host := v6(2, 0)
		for minute := range 4 {
			if got, want := p.allowClient(rule, "", host, now.Add(time.Duration(minute)*time.Minute)), minute < 3; got != want {
				t.Fatalf("one host, minute %d: %v, want %v", minute, got, want)
			}
		}
	})

	t.Run("IPv4 addresses have no site tier", func(t *testing.T) {
		var p limitPool
		for i := range 100 {
			for _, ip := range []string{fmt.Sprintf("203.0.113.%d", i), fmt.Sprintf("::ffff:198.51.100.%d", i)} {
				if !p.allowClient(rule, "", ip, now) {
					t.Fatalf("%s refused", ip)
				}
			}
		}
		if n := len(p.sites.entries); n != 0 {
			t.Fatalf("%d site keys for IPv4 clients", n)
		}
	})
}

// A request its /48 refuses is charged to its host no more than to the /48,
// even if the host had room: the host keeps its count for when the /48's
// window ends.
func TestLimitPoolSiteRefusalDoesNotChargeHost(t *testing.T) {
	var p limitPool
	rule := limitRule{limits: []rateLimit{{time.Minute, 2}}}
	t0 := time.Unix(1_700_000_000, 0)
	v6 := func(host int) string { return fmt.Sprintf("2001:db8:1:%x::1", host) }
	a := v6(1000)
	if !p.allowClient(rule, "", v6(0), t0) { // the /48's window: t0 to t0+60s
		t.Fatal("first request refused")
	}
	if !p.allowClient(rule, "", a, t0.Add(30*time.Second)) { // a's window: t0+30s to t0+90s
		t.Fatal("a's first request refused")
	}
	for i := 1; i < siteLimitFactor; i++ { // the rest of the /48's 16, by t0+31s
		for range 2 {
			if !p.allowClient(rule, "", v6(i), t0.Add(31*time.Second)) {
				t.Fatalf("host %d refused before the /48 was full", i)
			}
		}
	}
	if p.allowClient(rule, "", a, t0.Add(32*time.Second)) {
		t.Fatal("a allowed with its /48 full")
	}
	if !p.allowClient(rule, "", a, t0.Add(61*time.Second)) {
		t.Fatal("a refused at t0+61s, in a new /48 window with 1 of its own 2 used: the /48's refusal was charged to a")
	}
}

// /48 keys are kept in a tier of their own, with a cap of their own: hosts
// churning through the host tier, past its cap, don't evict a /48's count.
func TestLimitPoolSitesHaveTheirOwnTier(t *testing.T) {
	var p limitPool
	rule := limitRule{limits: []rateLimit{{time.Minute, 1}}, maxKeys: 4}
	now := time.Unix(1_700_000_000, 0)
	v6 := func(site, host int) string { return fmt.Sprintf("2001:db8:%x:%x::1", site, host) }
	for i := range siteLimitFactor {
		if !p.allowClient(rule, "", v6(1, i), now) {
			t.Fatalf("host %d refused", i)
		}
	}
	if _, ok := p.sites.entries["2001:db8:1::/48"]; !ok || len(p.sites.entries) != 1 {
		t.Fatalf("site tier holds %d keys, want only 2001:db8:1::/48", len(p.sites.entries))
	}
	if _, ok := p.keys.entries["2001:db8:1::/48"]; ok {
		t.Fatal("the /48's key is in the host tier")
	}
	for i := range 100 {
		if !p.allowClient(rule, "", fmt.Sprintf("203.0.113.%d", i), now) {
			t.Fatalf("IPv4 client %d refused", i)
		}
	}
	if n := len(p.keys.entries); n != 4 {
		t.Fatalf("host tier holds %d keys, want its cap of 4", n)
	}
	if p.allowClient(rule, "", v6(1, 100), now) {
		t.Fatal("100 IPv4 clients evicted the full /48's count from the pool")
	}
	for i := 2; i < 10; i++ {
		p.allowClient(rule, "", v6(i, 0), now)
	}
	if n := len(p.sites.entries); n != 4 {
		t.Fatalf("site tier holds %d keys after 9 /48s, want its cap of 4", n)
	}
}

func TestClientKeys(t *testing.T) {
	for in, want := range map[string][3]string{
		"192.0.2.7":            {"192.0.2.7", "", "false"},
		"::ffff:192.0.2.7":     {"192.0.2.7", "", "false"},
		"2001:db8:1:2:3:4:5:6": {"2001:db8:1:2::/64", "2001:db8:1::/48", "true"},
		"2001:db8:1:ffff::1":   {"2001:db8:1:ffff::/64", "2001:db8:1::/48", "true"},
		"fe80::1%eth0":         {"fe80::/64", "fe80::/48", "true"},
		"not an address":       {"not an address", "", "false"},
	} {
		host, site, ok := clientKeys(in)
		if got := [3]string{host, site, fmt.Sprint(ok)}; got != want {
			t.Errorf("clientKeys(%q) = %q, want %q", in, got, want)
		}
	}
}

// A pool's windows are fixed by its first call: its live lists are in
// finishing order only if every key's window has the same length.
func TestLimitPoolRefusesOtherWindows(t *testing.T) {
	var p limitPool
	p.allow(limitRule{limits: []rateLimit{{time.Minute, 5}}}, "a", time.Now())
	p.allow(limitRule{limits: []rateLimit{{time.Minute, 50}}}, "b", time.Now())
	defer func() {
		if recover() == nil {
			t.Fatal("a pool used with another window did not panic")
		}
	}()
	p.allow(limitRule{limits: []rateLimit{{time.Hour, 5}}}, "c", time.Now())
}

// A rule with a hotAt has one limit, as a key's heat is only updated when it
// is charged (see checkRule). The check holds on every call, not only the one
// that fixes a pool's windows.
func TestLimitPoolHotAtNeedsOneWindow(t *testing.T) {
	two := []rateLimit{{time.Minute, 5}, {time.Hour, 50}}
	for _, used := range []bool{false, true} {
		var p limitPool
		if used {
			p.allow(limitRule{limits: two}, "a", time.Now())
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("a rule with a hotAt and two limits did not panic (pool already used: %v)", used)
				}
			}()
			p.allow(limitRule{limits: two, hotAt: 3}, "b", time.Now())
		}()
	}
}
