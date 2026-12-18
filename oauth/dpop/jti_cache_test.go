package dpop

import (
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeClock lets tests move a ReplayCache or a Manager through time.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// drive makes dm go by c: the times of its proofs, and its nonces.
func (c *fakeClock) drive(dm *Manager) {
	dm.now = c.now
	start := c.t
	dm.nonce.start = start
	dm.nonce.elapsed = func() time.Duration { return c.t.Sub(start) }
}

// testGeneration is how long a generation of a test's cache is.
const testGeneration = 10 * time.Second

func (c *fakeClock) generation(ahead time.Duration) int64 {
	return c.t.Add(ahead).UnixNano() / int64(testGeneration)
}

// testCache takes how long an entry must be remembered.
type testCache struct {
	*ReplayCache
	clock *fakeClock
}

func (c *testCache) Unique(pool int, namespace, key string, ttl time.Duration) (bool, error) {
	return c.ReplayCache.Unique(pool, namespace, key, c.clock.generation(ttl))
}

func newTestReplayCache(max int) (*testCache, *fakeClock) {
	return newTestReplayCachePools(ReplayLimits{Max: max, MaxPerNamespace: max})
}

func newTestReplayCachePools(limits ...ReplayLimits) (*testCache, *fakeClock) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	pools := make([]ReplayPool, len(limits))
	for i, l := range limits {
		pools[i] = ReplayPool{Name: fmt.Sprint("pool ", i), ReplayLimits: l}
	}
	c := NewReplayCache(func() int64 { return clock.generation(0) }, slog.New(slog.DiscardHandler), pools...)
	return &testCache{c, clock}, clock
}

func mustUnique(t *testing.T, c *testCache, key string, ttl time.Duration) bool {
	t.Helper()
	unique, err := c.Unique(0, "", key, ttl)
	if err != nil {
		t.Fatalf("Unique(%q): %v", key, err)
	}
	return unique
}

func TestReplayCacheReportsARepeatedKey(t *testing.T) {
	c, _ := newTestReplayCache(10)
	if !mustUnique(t, c, "proof-1", time.Minute) {
		t.Fatal("a new key was reported as a replay")
	}
	if mustUnique(t, c, "proof-1", time.Minute) {
		t.Fatal("a repeated key was not reported as a replay")
	}
	if !mustUnique(t, c, "proof-2", time.Minute) {
		t.Fatal("a second new key was reported as a replay")
	}
}

// Filling the cache must not flush a live entry: an attacker able to mint
// valid credentials could otherwise evict a victim's jti and replay it.
func TestReplayCacheNeverForgetsALiveEntry(t *testing.T) {
	const max = 100
	c, clock := newTestReplayCache(max)
	if !mustUnique(t, c, "victim", time.Minute) {
		t.Fatal("victim key reported as a replay")
	}
	full := 0
	for i := 0; i < 2*max; i++ {
		if _, err := c.Unique(0, "", fmt.Sprintf("flood-%d", i), time.Minute); errors.Is(err, ErrReplayCacheFull) {
			full++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if full == 0 {
		t.Fatal("cache accepted more live entries than its cap")
	}
	if c.Len(0) > max {
		t.Fatalf("cache holds %d entries, cap %d", c.Len(0), max)
	}
	clock.advance(59 * time.Second)
	if unique, _ := c.Unique(0, "", "victim", time.Minute); unique {
		t.Fatal("flooding the cache let a live key be used again")
	}
}

// A key is reusable once its generation has ended, and not before. Ended
// generations are dropped as Unique is called, which is all production does, so the
// cache does not grow.
func TestReplayCacheExpiresEntries(t *testing.T) {
	c, clock := newTestReplayCache(1000)
	for i := 0; i < 100; i++ {
		mustUnique(t, c, fmt.Sprintf("old-%d", i), 10*time.Second)
	}
	clock.advance(10*time.Second - time.Nanosecond)
	if mustUnique(t, c, "old-0", 10*time.Second) {
		t.Fatal("key reusable before its TTL")
	}
	clock.advance(time.Nanosecond + testGeneration)
	if !mustUnique(t, c, "old-1", 10*time.Second) {
		t.Fatal("key still refused once its generation has ended")
	}
	clock.advance(testGeneration)
	mustUnique(t, c, "new", 10*time.Second)
	if n := c.Len(0); n != 2 {
		t.Fatalf("ended entries not dropped: %d entries remain, want 2", n)
	}
	if n := len(c.sets); n > 2 {
		t.Fatalf("ended generations not dropped: %d remain", n)
	}
}

// At the cap, ended generations make room before anything is refused.
func TestReplayCacheFullDropsExpiredFirst(t *testing.T) {
	c, clock := newTestReplayCache(3)
	for _, k := range []string{"a", "b", "c"} {
		mustUnique(t, c, k, 5*time.Second)
	}
	if _, err := c.Unique(0, "", "d", 5*time.Second); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("full cache: err = %v, want ErrReplayCacheFull", err)
	}
	clock.advance(5*time.Second + testGeneration)
	if !mustUnique(t, c, "d", 5*time.Second) {
		t.Fatal("expired entries did not make room")
	}
}

// A full cache must refuse in time independent of how many entries it holds:
// a refusal that scans every entry under the lock would throttle all DPoP
// traffic once the cache fills.
func TestReplayCacheFullRefusalDoesNoScan(t *testing.T) {
	refusals := func(max int) time.Duration {
		c, _ := newTestReplayCache(max)
		for i := 0; i < max; i++ {
			mustUnique(t, c, fmt.Sprintf("fill-%d", i), time.Minute)
		}
		start := time.Now()
		for i := 0; i < 2000; i++ {
			if _, err := c.Unique(0, "", fmt.Sprintf("refused-%d", i), time.Minute); !errors.Is(err, ErrReplayCacheFull) {
				t.Fatalf("err = %v, want ErrReplayCacheFull", err)
			}
		}
		return time.Since(start)
	}
	small, large := refusals(1_000), refusals(200_000)
	// A scan makes the large cache's refusals about 200 times slower; allow
	// a wide margin for noise.
	if large > 20*small+10*time.Millisecond {
		t.Fatalf("2000 refusals took %v at 200k entries vs %v at 1k: refusal cost grows with size", large, small)
	}
}

// Ended generations give their memory back: a flood does not leave the cache
// holding its peak size.
func TestReplayCacheReturnsMemory(t *testing.T) {
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	c, clock := newTestReplayCache(1_000_000)
	base := heap()
	for i := 0; i < 200_000; i++ {
		mustUnique(t, c, fmt.Sprintf("flood-%d", i), time.Minute)
	}
	peak := heap()
	clock.advance(time.Minute + testGeneration)
	mustUnique(t, c, "after", time.Minute)
	after := heap()
	if peak <= base {
		t.Fatalf("flood did not grow the heap (%d -> %d)", base, peak)
	}
	if grown, kept := peak-base, int64(after)-int64(base); kept > int64(grown/4) {
		t.Fatalf("after expiry the cache still holds %d of the %d bytes the flood added", kept, grown)
	}
	runtime.KeepAlive(c)
}

// One namespace (a client or an account) can only fill its own share of a
// pool; others keep working, and its share frees up as its entries expire.
func TestReplayCacheNamespaceQuota(t *testing.T) {
	c, clock := newTestReplayCachePools(ReplayLimits{Max: 100, MaxPerNamespace: 3})
	for i := 0; i < 3; i++ {
		if ok, err := c.Unique(0, "alice", fmt.Sprintf("a-%d", i), time.Minute); !ok || err != nil {
			t.Fatalf("alice %d: %v %v", i, ok, err)
		}
	}
	if _, err := c.Unique(0, "alice", "a-over", time.Minute); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("alice over quota: err = %v, want ErrReplayCacheFull", err)
	}
	if ok, err := c.Unique(0, "bob", "b-0", time.Minute); !ok || err != nil {
		t.Fatalf("bob blocked by alice's quota: %v %v", ok, err)
	}
	clock.advance(time.Minute + testGeneration)
	if ok, err := c.Unique(0, "alice", "a-later", time.Minute); !ok || err != nil {
		t.Fatalf("alice after expiry: %v %v", ok, err)
	}
	if len(c.sets) != 1 || c.sets[0].held[0].holders() != 1 {
		t.Fatalf("alice's and bob's entries are still counted: %d generations", len(c.sets))
	}
}

// Pools have their own capacity, but an identifier is single-use across the
// whole cache.
func TestReplayCachePoolsShareKeysNotCapacity(t *testing.T) {
	c, _ := newTestReplayCachePools(ReplayLimits{Max: 1, MaxPerNamespace: 1}, ReplayLimits{Max: 10, MaxPerNamespace: 10})
	if ok, err := c.Unique(0, "", "first", time.Minute); !ok || err != nil {
		t.Fatalf("pool 0: %v %v", ok, err)
	}
	if _, err := c.Unique(0, "", "second", time.Minute); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("pool 0 over cap: err = %v", err)
	}
	if ok, err := c.Unique(1, "", "second", time.Minute); !ok || err != nil {
		t.Fatalf("pool 1 blocked by a full pool 0: %v %v", ok, err)
	}
	if ok, err := c.Unique(1, "", "first", time.Minute); ok || err != nil {
		t.Fatalf("a key used in pool 0 was accepted in pool 1: %v %v", ok, err)
	}
}

// An entry takes the same however long its namespace's name is.
func TestReplayCacheKeepsNoLongNames(t *testing.T) {
	const n = 500
	c, _ := newTestReplayCachePools(ReplayLimits{Max: n, MaxPerNamespace: n})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := range n {
		name := fmt.Sprintf("http://localhost?redirect_uri=http://127.0.0.1/%0100000d", i)
		if unique, err := c.Unique(0, name, fmt.Sprint(i), time.Minute); !unique || err != nil {
			t.Fatal(unique, err)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if each := (int64(after.HeapAlloc) - int64(before.HeapAlloc)) / n; each > 1000 {
		t.Errorf("an entry takes %d bytes", each)
	}
	if c.Len(0) != n {
		t.Errorf("%d are remembered, want %d", c.Len(0), n)
	}
}

// Names are different however late they differ, and so are their counts.
func TestReplayCacheLongNamesShareNoCount(t *testing.T) {
	c, _ := newTestReplayCachePools(ReplayLimits{Max: 10, MaxPerNamespace: 1})
	long := strings.Repeat("a", 100_000)
	for _, name := range []string{long, long + "a", long + "b", long[1:], "a", ""} {
		if unique, err := c.Unique(0, name, "first of "+name, time.Minute); !unique || err != nil {
			t.Errorf("%d bytes ending in %.1q: %v, %v", len(name), name[max(0, len(name)-1):], unique, err)
		}
		if _, err := c.Unique(0, name, "second of "+name, time.Minute); !errors.Is(err, ErrReplayCacheFull) {
			t.Errorf("%d bytes: a second one gives %v, want ErrReplayCacheFull", len(name), err)
		}
	}
}
