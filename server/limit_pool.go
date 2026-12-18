package server

import (
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// rateLimit is a number of events allowed per window.
type rateLimit struct {
	window time.Duration
	limit  int
}

// limitRule is what a limitPool enforces: each limit in fixed windows per
// key, with at most maxKeys keys tracked in each tier.
type limitRule struct {
	limits  []rateLimit // one or two (maxLimitWindows)
	maxKeys int         // 0 means defaultPoolKeys; noKeyCap means no cap
	// hotAt, if positive, makes a key hot once its live window has counted
	// hotAt events. Eviction takes hot keys only when no other key is left,
	// so pushing a hot key out takes filling the tier with hot keys, hotAt
	// events each, rather than one event per key. A rule with a hotAt has
	// one limit (see checkRule).
	hotAt int
	// cost is what the event counts for, if not one. An event is allowed as
	// long as there is any room, so the last one can go over the limit.
	cost int
}

func (r limitRule) price() int { return max(r.cost, 1) }

const (
	// maxLimitWindows is the most limits a rule can have.
	maxLimitWindows = 2
	// defaultPoolKeys bounds the keys one tier of a limitPool tracks.
	defaultPoolKeys = 100_000
	// noKeyCap, as a rule's maxKeys, tracks every key that has a live
	// window. Only the space notification limiters, which never had a cap,
	// use it.
	noKeyCap = -1
	// siteLimitFactor is how many hosts' worth of events an IPv6 /48 is
	// allowed in a rule's shortest window, when a pool counts client
	// addresses. Its longer windows apply per host only.
	siteLimitFactor = 8
)

// limitPool counts events per key in fixed windows. The sign-in,
// deleteAccount, space notification, OAuth endpoint and unauthenticated
// endpoint limits all use it. The zero value is ready to use. Every call on
// one pool must give rules with the same windows in the same order; the
// limits may differ (the OAuth endpoints share a pool).
//
// An event is allowed if every window it is counted in, in every tier, has
// room. A refused event is charged nowhere.
//
// A key is dropped once all of its windows have finished, at the next call
// that uses its tier (the /48 tier is used only by IPv6 calls; until then
// its keys are bounded by its cap). Each window keeps its live keys in a list
// in the order the windows started, which, as every key's window has the
// same length, is also the order they finish. So finished keys are found at
// the fronts of those lists, however recently they were charged.
//
// A pool never refuses a key for want of room. At maxKeys, once finished keys
// are gone, a new key evicts the key least recently charged or refused, which
// resets that key's counts. A key that keeps sending, even refused, stays at
// the back, so resetting a client's count takes more keys sent from after it
// than the cap. allowClient's /48 tier is what keeps an IPv6 client, with
// 65,536 /64s to a /48, from doing that: the /48 tier has a cap of its own,
// which /64s can't use up. With a rule's hotAt, keys that have reached it
// are evicted only once no other key is left (see limitRule).
//
// Every call is O(1) amortized: a key goes onto a window's live list once
// each time that window starts and comes off it at most once, eviction takes
// the front of a list, and nothing scans the pool.
type limitPool struct {
	mu      sync.Mutex
	windows [maxLimitWindows]time.Duration
	nwin    int // 0 until the first call fixes windows
	keys    limitTier
	sites   limitTier // IPv6 /48s, for allowClient
}

type limitTier struct {
	entries map[string]*limitEntry
	// cold and hot between them hold every entry, each least recently
	// charged or refused first (links[0]); hot holds the entries that have
	// reached their rule's hotAt.
	cold, hot entryList
	// live[i] holds the entries whose window i is live, the soonest to
	// finish first (links[1+i]).
	live [maxLimitWindows]entryList
}

type limitEntry struct {
	key    string
	starts [maxLimitWindows]time.Time
	counts [maxLimitWindows]int
	links  [1 + maxLimitWindows]entryLink
	hot    bool // in limitTier.hot rather than cold
}

// entryLink is an entry's place in one entryList.
type entryLink struct {
	prev, next *limitEntry
	in         bool
}

// entryList is a doubly linked list of entries through their links[slot].
type entryList struct{ head, tail *limitEntry }

func (l *entryList) pushBack(e *limitEntry, slot int) {
	e.links[slot] = entryLink{prev: l.tail, in: true}
	if l.tail != nil {
		l.tail.links[slot].next = e
	} else {
		l.head = e
	}
	l.tail = e
}

func (l *entryList) remove(e *limitEntry, slot int) {
	ln := e.links[slot]
	if !ln.in {
		return
	}
	if ln.prev != nil {
		ln.prev.links[slot].next = ln.next
	} else {
		l.head = ln.next
	}
	if ln.next != nil {
		ln.next.links[slot].prev = ln.prev
	} else {
		l.tail = ln.prev
	}
	e.links[slot] = entryLink{}
}

// limitStatus is what came of one event, and where that leaves the limit that
// is nearest to refusing the next.
type limitStatus struct {
	ok        bool
	limit     rateLimit
	remaining int
	resets    time.Time // when the window ends
}

// tighter returns whichever of a and b says more about when the client may
// call: the refusal that lasts longer, or else the one with less left.
func (a limitStatus) tighter(b limitStatus) limitStatus {
	switch {
	case a.ok != b.ok:
		if a.ok {
			return b
		}
		return a
	case !a.ok && b.resets.After(a.resets), a.ok && b.remaining < a.remaining:
		return b
	}
	return a
}

// allow records one event for key if every limit in r allows it, and reports
// whether it did.
func (p *limitPool) allow(r limitRule, key string, now time.Time) bool {
	return p.count(r, key, now).ok
}

// count is allow, with the details.
func (p *limitPool) count(r limitRule, key string, now time.Time) limitStatus {
	return p.take(r, now, key, "", false, true)
}

// allowClient records one event from the client at ip, keyed by prefix and
// the client's host (see clientAddressKey), if r allows it. For an IPv6
// client it is also counted against the client's /48 in r's shortest window,
// which the /48 is allowed siteLimitFactor times: a /48 holds 65,536 /64s,
// and without a limit on the /48 one holder could send from as many hosts
// as it liked. Only the shortest window, because a /48 is often not one
// site (an ISP's customers, a carrier's phones, a cloud's tenants): a
// neighbour who spends the /48's budget blocks the others for that window at
// most, not for a day.
func (p *limitPool) allowClient(r limitRule, prefix, ip string, now time.Time) bool {
	return p.countClient(r, prefix, ip, now).ok
}

// countClient is allowClient, with the details.
func (p *limitPool) countClient(r limitRule, prefix, ip string, now time.Time) limitStatus {
	host, site, ok := clientKeys(ip)
	return p.take(r, now, prefix+host, prefix+site, ok, true)
}

// peekClient reports whether countClient would allow an event, and if not, the
// details, without recording one.
func (p *limitPool) peekClient(r limitRule, prefix, ip string, now time.Time) limitStatus {
	host, site, ok := clientKeys(ip)
	return p.take(r, now, prefix+host, prefix+site, ok, false)
}

// take counts an event for key, and for site if withSite, if there is room for
// it. Without charge it only says whether there is.
func (p *limitPool) take(r limitRule, now time.Time, key, site string, withSite, charge bool) limitStatus {
	for _, lim := range r.limits {
		if lim.limit < 1 {
			return limitStatus{limit: lim, resets: now.Add(lim.window)}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checkRule(r)
	type count struct {
		tier    *limitTier
		key     string
		factor  int
		windows uint8 // bit i set: counted in window i
		e       *limitEntry
	}
	counts := [2]count{
		{&p.keys, key, 1, 1<<p.nwin - 1, nil},
		{&p.sites, site, siteLimitFactor, 1 << shortestWindow(r.limits), nil},
	}
	n := 1
	if withSite {
		n = 2
	}
	status := limitStatus{ok: true}
	for i := range counts[:n] {
		c := &counts[i]
		c.tier.dropFinished(p.windows[:p.nwin], now)
		c.e = c.tier.entries[c.key]
		if c.e != nil {
			if st := c.e.status(r.limits, c.windows, c.factor, 0, now); !st.ok {
				status = st.tighter(status)
			}
		}
	}
	if !status.ok {
		for _, c := range counts[:n] {
			if c.e != nil {
				c.tier.touch(c.e)
			}
		}
		return status
	}
	if !charge {
		return status
	}
	maxKeys := r.maxKeys
	if maxKeys == 0 {
		maxKeys = defaultPoolKeys
	}
	for i, c := range counts[:n] {
		if c.e == nil {
			c.e = c.tier.admit(c.key, maxKeys)
		}
		c.tier.charge(c.e, r.limits, c.windows, r.price(), now)
		c.tier.heat(c.e, r.hotAt, now, r.limits)
		c.tier.touch(c.e)
		if st := c.e.status(r.limits, c.windows, c.factor, r.price(), now); i == 0 {
			status = st
		} else {
			status = status.tighter(st)
		}
	}
	return status
}

// checkRule panics if r can't be used with the pool. A rule with a hotAt
// has one limit: heat runs only when a key is charged, so a key's place in
// the hot list is as of its last charge. With one window that is exact, as a
// key whose window has finished is dropped (dropFinished) before anything is
// evicted, or restarted and reheated if charged. With two, a key hot in its
// shorter window would stay hot after that window finished, and be evicted
// last, for as long as its longer window ran.
//
// It also records the pool's windows on its first call and panics if a
// later call's differ: the live lists are only in finishing order if every
// key's window i has the same length.
func (p *limitPool) checkRule(r limitRule) {
	if r.hotAt > 0 && len(r.limits) > 1 {
		panic(fmt.Sprintf("limitPool: hotAt %d with %d limits, want one", r.hotAt, len(r.limits)))
	}
	limits := r.limits
	if p.nwin == 0 {
		if len(limits) == 0 || len(limits) > maxLimitWindows {
			panic(fmt.Sprintf("limitPool: %d limits, want 1 to %d", len(limits), maxLimitWindows))
		}
		for i, lim := range limits {
			p.windows[i] = lim.window
		}
		p.nwin = len(limits)
		return
	}
	same := len(limits) == p.nwin
	for i := 0; same && i < p.nwin; i++ {
		same = limits[i].window == p.windows[i]
	}
	if !same {
		panic(fmt.Sprintf("limitPool: windows %v used with a pool fixed at %v", limits, p.windows[:p.nwin]))
	}
}

// dropFinished drops the entries all of whose windows have finished. Callers
// read the clock before taking the lock, so now can step back slightly
// between calls and a live list be out of order by as much; that only delays
// a drop by as long.
func (t *limitTier) dropFinished(windows []time.Duration, now time.Time) {
	for i, w := range windows {
		l := &t.live[i]
		for e := l.head; e != nil && now.Sub(e.starts[i]) >= w; e = l.head {
			l.remove(e, 1+i)
			if !e.isLive(len(windows)) {
				t.order(e).remove(e, 0)
				delete(t.entries, e.key)
			}
		}
	}
}

func (e *limitEntry) isLive(nwin int) bool {
	for i := range nwin {
		if e.links[1+i].in {
			return true
		}
	}
	return false
}

// shortestWindow returns the index of the shortest of limits' windows.
func shortestWindow(limits []rateLimit) int {
	s := 0
	for i, lim := range limits {
		if lim.window < limits[s].window {
			s = i
		}
	}
	return s
}

// status is the state of e's windows (a bit per window), each allowed its limit
// times factor. The events counted just now are not held against it.
func (e *limitEntry) status(limits []rateLimit, windows uint8, factor, counted int, now time.Time) limitStatus {
	var tightest limitStatus
	first := true
	for i, lim := range limits {
		if windows&(1<<i) == 0 {
			continue
		}
		lim.limit *= factor
		st := limitStatus{ok: true, limit: lim, remaining: lim.limit, resets: now.Add(lim.window)}
		if now.Sub(e.starts[i]) < lim.window {
			st.remaining = max(lim.limit-e.counts[i], 0)
			st.ok = e.counts[i]-counted < lim.limit
			st.resets = e.starts[i].Add(lim.window)
		}
		if first {
			tightest, first = st, false
		} else {
			tightest = tightest.tighter(st)
		}
	}
	return tightest
}

// charge counts an event of the given cost in each window of e in windows (a bit
// per window), starting afresh any that has finished.
func (t *limitTier) charge(e *limitEntry, limits []rateLimit, windows uint8, cost int, now time.Time) {
	for i, lim := range limits {
		if windows&(1<<i) == 0 {
			continue
		}
		if now.Sub(e.starts[i]) >= lim.window {
			e.starts[i], e.counts[i] = now, 0
			t.live[i].remove(e, 1+i)
			t.live[i].pushBack(e, 1+i)
		}
		e.counts[i] += cost
	}
}

// heat moves e between the cold and hot lists if it has reached hotAt in a
// live window, or no longer has. Without a hotAt every entry stays cold.
func (t *limitTier) heat(e *limitEntry, hotAt int, now time.Time, limits []rateLimit) {
	hot := false
	for i, lim := range limits {
		if hotAt > 0 && e.counts[i] >= hotAt && now.Sub(e.starts[i]) < lim.window {
			hot = true
		}
	}
	if hot != e.hot {
		t.order(e).remove(e, 0)
		e.hot = hot
		t.order(e).pushBack(e, 0)
	}
}

// order is the eviction list e is in.
func (t *limitTier) order(e *limitEntry) *entryList {
	if e.hot {
		return &t.hot
	}
	return &t.cold
}

// touch moves e to the back of its eviction list.
func (t *limitTier) touch(e *limitEntry) {
	l := t.order(e)
	l.remove(e, 0)
	l.pushBack(e, 0)
}

// admit adds an entry for key. If the tier holds maxKeys (a negative maxKeys
// is no cap), it first evicts the least recently charged or refused cold
// entry, or hot entry if none is cold.
func (t *limitTier) admit(key string, maxKeys int) *limitEntry {
	if t.entries == nil {
		t.entries = map[string]*limitEntry{}
	}
	if maxKeys > 0 && len(t.entries) >= maxKeys {
		victim := t.cold.head
		if victim == nil {
			victim = t.hot.head
		}
		t.evict(victim)
	}
	e := &limitEntry{key: key}
	t.entries[key] = e
	return e
}

func (t *limitTier) evict(e *limitEntry) {
	t.order(e).remove(e, 0)
	for i := range t.live {
		t.live[i].remove(e, 1+i)
	}
	delete(t.entries, e.key)
}

// len reports how many keys the pool tracks, in every tier.
func (p *limitPool) len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.keys.entries) + len(p.sites.entries)
}

// clientKeys returns the keys a client address is limited by: host is an
// IPv4 address as is, or an IPv6 address's /64, since a single host or site
// is usually given a whole /64 and could otherwise rotate through it freely;
// site, when ok, is an IPv6 address's /48. An unparseable value is its own
// host key and has no site.
func clientKeys(ip string) (host, site string, ok bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip, "", false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String(), "", false
	}
	addr = addr.WithZone("")
	p64, err := addr.Prefix(64)
	if err != nil {
		return ip, "", false
	}
	p48, err := addr.Prefix(48)
	if err != nil {
		return p64.String(), "", false
	}
	return p64.String(), p48.String(), true
}

// clientAddressKey is the rate-limit key for a client's host: an IPv4
// address as is, an IPv6 address by its /64. An unparseable value is used as
// is.
func clientAddressKey(ip string) string {
	host, _, _ := clientKeys(ip)
	return host
}

// limitNow is the time the server's limits are counted at, and reset codes
// issued at, so tests can move both on one clock by setting limitClock.
func (s *Server) limitNow() time.Time {
	if s.limitClock != nil {
		return s.limitClock()
	}
	return time.Now()
}
