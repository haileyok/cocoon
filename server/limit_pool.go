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
}

const (
	// maxLimitWindows is the most limits a rule can have.
	maxLimitWindows = 2
	// defaultPoolKeys bounds the keys one tier of a limitPool tracks.
	defaultPoolKeys = 100_000
	// noKeyCap, as a rule's maxKeys, tracks every key that has a live
	// window. Only the limiters that never had a cap use it (sign-in,
	// deleteAccount and space notifications).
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
// which /64s can't use up.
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
	// lru holds every entry, least recently charged or refused first
	// (links[0]).
	lru entryList
	// live[i] holds the entries whose window i is live, the soonest to
	// finish first (links[1+i]).
	live [maxLimitWindows]entryList
}

type limitEntry struct {
	key    string
	starts [maxLimitWindows]time.Time
	counts [maxLimitWindows]int
	links  [1 + maxLimitWindows]entryLink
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

// allow records one event for key if every limit in r allows it, and reports
// whether it did.
func (p *limitPool) allow(r limitRule, key string, now time.Time) bool {
	return p.take(r, now, key, "", false)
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
	host, site, ok := clientKeys(ip)
	if !ok {
		return p.take(r, now, prefix+host, "", false)
	}
	return p.take(r, now, prefix+host, prefix+site, true)
}

func (p *limitPool) take(r limitRule, now time.Time, key, site string, withSite bool) bool {
	for _, lim := range r.limits {
		if lim.limit < 1 {
			return false
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fixWindows(r.limits)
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
	ok := true
	for i := range counts[:n] {
		c := &counts[i]
		c.tier.dropFinished(p.windows[:p.nwin], now)
		c.e = c.tier.entries[c.key]
		if c.e != nil && !c.e.hasRoom(r.limits, c.windows, c.factor, now) {
			ok = false
		}
	}
	if !ok {
		for _, c := range counts[:n] {
			if c.e != nil {
				c.tier.touch(c.e)
			}
		}
		return false
	}
	maxKeys := r.maxKeys
	if maxKeys == 0 {
		maxKeys = defaultPoolKeys
	}
	for _, c := range counts[:n] {
		if c.e == nil {
			c.e = c.tier.admit(c.key, maxKeys)
		}
		c.tier.charge(c.e, r.limits, c.windows, now)
		c.tier.touch(c.e)
	}
	return true
}

// fixWindows records the pool's windows on its first call and panics if a
// later call's differ: the live lists are only in finishing order if every
// key's window i has the same length.
func (p *limitPool) fixWindows(limits []rateLimit) {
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
				t.lru.remove(e, 0)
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

// hasRoom reports whether each live window of e in windows (a bit per
// window) is under its limit times factor.
func (e *limitEntry) hasRoom(limits []rateLimit, windows uint8, factor int, now time.Time) bool {
	for i, lim := range limits {
		if windows&(1<<i) == 0 {
			continue
		}
		if now.Sub(e.starts[i]) < lim.window && e.counts[i] >= lim.limit*factor {
			return false
		}
	}
	return true
}

// charge counts one event in each window of e in windows (a bit per
// window), starting afresh any that has finished.
func (t *limitTier) charge(e *limitEntry, limits []rateLimit, windows uint8, now time.Time) {
	for i, lim := range limits {
		if windows&(1<<i) == 0 {
			continue
		}
		if now.Sub(e.starts[i]) >= lim.window {
			e.starts[i], e.counts[i] = now, 0
			t.live[i].remove(e, 1+i)
			t.live[i].pushBack(e, 1+i)
		}
		e.counts[i]++
	}
}

// touch moves e to the back of the eviction order.
func (t *limitTier) touch(e *limitEntry) {
	t.lru.remove(e, 0)
	t.lru.pushBack(e, 0)
}

// admit adds an entry for key, first evicting the least recently charged or
// refused entry if the tier holds maxKeys (a negative maxKeys is no cap).
func (t *limitTier) admit(key string, maxKeys int) *limitEntry {
	if t.entries == nil {
		t.entries = map[string]*limitEntry{}
	}
	if maxKeys > 0 && len(t.entries) >= maxKeys {
		t.evict(t.lru.head)
	}
	e := &limitEntry{key: key}
	t.entries[key] = e
	return e
}

func (t *limitTier) evict(e *limitEntry) {
	t.lru.remove(e, 0)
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
