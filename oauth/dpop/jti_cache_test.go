package dpop

import "testing"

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
