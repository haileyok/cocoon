package server

import (
	"context"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
)

// TestUseSpaceTokenOnceSweep checks single use still holds with the expired
// jti sweep throttled, that a sweep deletes expired rows, and that a second
// use inside the interval does not sweep again.
func TestUseSpaceTokenOnceSweep(t *testing.T) {
	s := newSubscribeTestServer(t)
	ctx := context.Background()
	gdb := s.db.Client()
	now := time.Now().Unix()
	exp := now + 300
	count := func() int64 {
		var n int64
		if err := gdb.Model(&models.SpaceUsedJti{}).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}

	if err := gdb.Create(&models.SpaceUsedJti{Namespace: "delegation:did:plc:old", Jti: "gone", ExpiresAt: now - 3600}).Error; err != nil {
		t.Fatal(err)
	}
	ok, err := s.useSpaceTokenOnce(ctx, "delegation", "did:plc:a", "j1", exp)
	if err != nil || !ok {
		t.Fatalf("first use: ok=%v err=%v", ok, err)
	}
	if n := count(); n != 1 {
		t.Fatalf("after the first use's sweep: %d rows, want only j1", n)
	}
	if ok, err := s.useSpaceTokenOnce(ctx, "delegation", "did:plc:a", "j1", exp); err != nil || ok {
		t.Fatalf("replay: ok=%v err=%v, want rejected", ok, err)
	}

	// Inside the interval an expired row is left for the next sweep.
	if err := gdb.Create(&models.SpaceUsedJti{Namespace: "delegation:did:plc:old", Jti: "later", ExpiresAt: now - 3600}).Error; err != nil {
		t.Fatal(err)
	}
	if ok, err := s.useSpaceTokenOnce(ctx, "delegation", "did:plc:a", "j2", exp); err != nil || !ok {
		t.Fatalf("second use: ok=%v err=%v", ok, err)
	}
	if n := count(); n != 3 {
		t.Fatalf("inside the sweep interval: %d rows, want 3 (j1, j2 and the unswept expired one)", n)
	}

	// Once the interval has passed the next use sweeps again.
	s.jtiSweptAt.Store(now - jtiSweepIntervalSec)
	if ok, err := s.useSpaceTokenOnce(ctx, "delegation", "did:plc:a", "j3", exp); err != nil || !ok {
		t.Fatalf("third use: ok=%v err=%v", ok, err)
	}
	if n := count(); n != 3 {
		t.Fatalf("after the interval: %d rows, want j1, j2 and j3", n)
	}
	if ok, err := s.useSpaceTokenOnce(ctx, "delegation", "did:plc:a", "j2", exp); err != nil || ok {
		t.Fatalf("replay of j2: ok=%v err=%v, want rejected", ok, err)
	}
}
