package dpop

import (
	"testing"
	"time"
)

func TestJTICacheReportsARepeatedJTI(t *testing.T) {
	c := newJTICache(10)
	if c.add("proof-1") {
		t.Fatal("a new jti was reported as a replay")
	}
	if !c.add("proof-1") {
		t.Fatal("a repeated jti was not reported as a replay")
	}
	if c.add("proof-2") {
		t.Fatal("a second new jti was reported as a replay")
	}
}

func TestJTICacheDoesNotReportAnEvictionAsARepeat(t *testing.T) {
	c := newJTICache(2)
	for _, jti := range []string{"a", "b", "c", "d"} {
		if c.add(jti) {
			t.Fatalf("new jti %q was reported as a replay once the cache was full", jti)
		}
	}
}

func TestReplayCacheExpires(t *testing.T) {
	c := NewReplayCache(10)
	if !c.Unique("a", time.Second) {
		t.Fatal("a new key was reported as a replay")
	}
	if c.Unique("a", time.Second) {
		t.Fatal("a repeated key was not reported as a replay")
	}
	time.Sleep(1100 * time.Millisecond)
	c.c.cache.DeleteExpired()
	if !c.Unique("a", time.Second) {
		t.Fatal("an expired key was still reported as a replay")
	}
}
