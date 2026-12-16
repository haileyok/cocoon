package dpop

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// fakeClock lets tests move a ReplayCache through time.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestReplayCache(max int) (*ReplayCache, *fakeClock) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	c := NewReplayCache(max)
	c.now = clock.now
	return c, clock
}

func mustUnique(t *testing.T, c *ReplayCache, key string, ttl time.Duration) bool {
	t.Helper()
	unique, err := c.Unique(key, ttl)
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
		if _, err := c.Unique(fmt.Sprintf("flood-%d", i), time.Minute); errors.Is(err, ErrReplayCacheFull) {
			full++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if full == 0 {
		t.Fatal("cache accepted more live entries than its cap")
	}
	if c.Len() > max {
		t.Fatalf("cache holds %d entries, cap %d", c.Len(), max)
	}
	clock.advance(59 * time.Second)
	if unique, _ := c.Unique("victim", time.Minute); unique {
		t.Fatal("flooding the cache let a live key be used again")
	}
}

// Expired entries are swept as Unique is called, which is all production
// does: a key can be reused after its TTL and the cache does not grow.
func TestReplayCacheExpiresEntries(t *testing.T) {
	c, clock := newTestReplayCache(1000)
	for i := 0; i < 100; i++ {
		mustUnique(t, c, fmt.Sprintf("old-%d", i), 10*time.Second)
	}
	clock.advance(9 * time.Second)
	if mustUnique(t, c, "old-0", 10*time.Second) {
		t.Fatal("key reusable before its TTL")
	}
	clock.advance(replaySweepInterval)
	if !mustUnique(t, c, "old-1", 10*time.Second) {
		t.Fatal("key still refused after its TTL")
	}
	if n := c.Len(); n != 1 {
		t.Fatalf("expired entries not swept: %d entries remain, want 1", n)
	}
}

// At the cap, expired entries make room before anything is refused.
func TestReplayCacheFullSweepsExpiredFirst(t *testing.T) {
	c, clock := newTestReplayCache(3)
	for _, k := range []string{"a", "b", "c"} {
		mustUnique(t, c, k, 5*time.Second)
	}
	if _, err := c.Unique("d", 5*time.Second); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("full cache: err = %v, want ErrReplayCacheFull", err)
	}
	clock.advance(6 * time.Second) // expired, but before the periodic sweep is due
	if !mustUnique(t, c, "d", 5*time.Second) {
		t.Fatal("expired entries did not make room")
	}
}
