package provider

import (
	"testing"
	"time"

	"github.com/haileyok/cocoon/oauth/constants"
)

// The replay window must cover every instant at which the assertion could
// still be accepted, and no more than the iat-based bound.
func TestClientAssertionReplayTTL(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	maxWindow := constants.ClientAssertionMaxAge + constants.ClientAssertionClockSkew
	f := func(d time.Duration) *float64 { v := float64(now.Add(d).Unix()); return &v }

	for _, tt := range []struct {
		name string
		exp  *float64
		min  time.Duration
		max  time.Duration
	}{
		{"no exp", nil, maxWindow, maxWindow + time.Second},
		{"far exp", f(time.Hour), maxWindow, maxWindow + time.Second},
		{"near exp", f(10 * time.Second), 10*time.Second + constants.ClientAssertionClockSkew, 10*time.Second + constants.ClientAssertionClockSkew + time.Second},
		// Expired by less than the skew: still accepted, so still remembered
		// until exp+skew.
		{"exp inside skew window", f(-10 * time.Second), constants.ClientAssertionClockSkew - 10*time.Second, constants.ClientAssertionClockSkew - 9*time.Second},
		// Expired beyond the skew: the assertion is rejected before the replay
		// check; the TTL is non-positive and ReplayCache clamps it to a second.
		{"exp in the past", f(-time.Hour), -time.Hour, time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := clientAssertionReplayTTL(tt.exp, now)
			if got < tt.min || got > tt.max {
				t.Fatalf("ttl = %v, want in [%v, %v]", got, tt.min, tt.max)
			}
		})
	}
}

func TestClientAssertionReplayKeyIsUnambiguous(t *testing.T) {
	if clientAssertionReplayKey("a:b", "c") == clientAssertionReplayKey("a", "b:c") {
		t.Fatal("distinct (client_id, jti) pairs share a replay key")
	}
}
