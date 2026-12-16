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
	p := limitPool{maxKeys: 3}
	now := time.Now()
	for i, key := range []string{"a", "b", "c"} {
		if !p.allow(testPoolLimits, key, now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("%s refused", key)
		}
	}
	if !p.allow(testPoolLimits, "new", now.Add(3*time.Second)) {
		t.Fatal("a full pool refused a new key")
	}
	if p.len() != 3 {
		t.Fatalf("%d keys tracked, want 3", p.len())
	}
	// "a" was evicted, so it starts afresh; "b" and "c" keep their counts.
	if !p.allow(testPoolLimits, "a", now.Add(4*time.Second)) {
		t.Fatal("the evicted key was not the oldest")
	}
	if p.allow(testPoolLimits, "c", now.Add(5*time.Second)) {
		t.Fatal("a tracked key lost its count")
	}

	// Eviction goes by when a key was last charged, not when it was added:
	// "x" is added before "y" but charged again later, so "y" goes first.
	q := limitPool{maxKeys: 2}
	q.allow(testPoolLimits, "x", now)
	q.allow(testPoolLimits, "y", now.Add(time.Second))
	if !q.allow(testPoolLimits, "x", now.Add(2*time.Minute)) {
		t.Fatal("x refused after its minute")
	}
	q.allow(testPoolLimits, "z", now.Add(2*time.Minute+time.Second))
	if q.allow(testPoolLimits, "x", now.Add(2*time.Minute+2*time.Second)) {
		t.Fatal("x, the key charged most recently, was evicted")
	}
	if !q.allow(testPoolLimits, "y", now.Add(2*time.Minute+3*time.Second)) {
		t.Fatal("y, the key charged least recently, was not evicted")
	}
}

// With the pool full, admitting a new key costs no more than a few map and
// list operations: no scan of the pool.
func TestLimitPoolFullCostIsBounded(t *testing.T) {
	var p limitPool
	now := time.Now()
	for i := range defaultPoolKeys {
		p.allow(testPoolLimits, fmt.Sprint("fill", i), now)
	}
	const calls = 2000
	start := time.Now()
	for i := range calls {
		if !p.allow(testPoolLimits, fmt.Sprint("new", i), now) {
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
	now := time.Now()
	if !p.allow(testPoolLimits, "k", now) {
		t.Fatal("first event refused")
	}
	for range 10 {
		if p.allow(testPoolLimits, "k", now) {
			t.Fatal("second event in the minute allowed")
		}
	}
	// The hour allows 5: one each minute for four more minutes.
	for i := 1; i < testPoolLimits[1].limit; i++ {
		if !p.allow(testPoolLimits, "k", now.Add(time.Duration(i)*time.Minute)) {
			t.Fatalf("event %d of the hour refused: refusals were charged", i+1)
		}
	}
	if p.allow(testPoolLimits, "k", now.Add(10*time.Minute)) {
		t.Fatal("sixth event of the hour allowed")
	}
}

// Keys idle for longer than the longest window are dropped.
func TestLimitPoolDropsIdleKeys(t *testing.T) {
	var p limitPool
	now := time.Now()
	for i := range 100 {
		p.allow(testPoolLimits, fmt.Sprint(i), now)
	}
	p.allow(testPoolLimits, "late", now.Add(2*time.Hour))
	if p.len() != 1 {
		t.Fatalf("%d keys tracked after the others went idle, want 1", p.len())
	}
}

// A call with an earlier time than the key's last charge (callers read the
// clock before taking the lock) doesn't move its last charge back, so the key
// isn't dropped as idle while its window is live.
func TestLimitPoolLastNeverMovesBack(t *testing.T) {
	var p limitPool
	limits := []rateLimit{{time.Hour, 100}}
	now := time.Now()
	p.allow(limits, "a", now.Add(10*time.Minute))
	p.allow(limits, "a", now)
	p.allow(limits, "b", now.Add(61*time.Minute))
	if p.len() != 2 {
		t.Fatalf("%d keys tracked, want 2: a was dropped while charged 51 minutes ago", p.len())
	}
}
