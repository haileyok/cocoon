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

// The texts are what the reference answers a token request with (compareClientAuth).
func TestValidateBinding(t *testing.T) {
	bound := ClientAuth{Method: "private_key_jwt", Alg: "ES256", Kid: "k1", Jkt: "thumb"}
	const otherKey = "The session was initiated with a different key than the client assertion currently used"
	for _, tt := range []struct {
		name             string
		initial, current ClientAuth
		want             string
	}{
		{"same key, another assertion", bound, ClientAuth{Method: "private_key_jwt", Alg: "ES256", Kid: "k1", Jkt: "thumb", Jti: "2"}, ""},
		{"public client", ClientAuth{Method: "none"}, ClientAuth{Method: "none"}, ""},
		{"public client that became confidential", ClientAuth{Method: "none"}, bound, ""},
		{"not recorded", ClientAuth{}, bound, ""},
		{"confidential client that became public", bound, ClientAuth{Method: "none"}, "Client authentication method mismatch (expected private_key_jwt)"},
		{"other kid", bound, ClientAuth{Method: "private_key_jwt", Alg: "ES256", Kid: "k2", Jkt: "thumb"}, otherKey},
		{"other alg", bound, ClientAuth{Method: "private_key_jwt", Alg: "ES384", Kid: "k1", Jkt: "thumb"}, otherKey},
		{"other key", bound, ClientAuth{Method: "private_key_jwt", Alg: "ES256", Kid: "k1", Jkt: "other"}, otherKey},
		{"unknown method", ClientAuth{Method: "magic"}, bound, `Invalid method "magic"`},
	} {
		got := ""
		if err := tt.initial.ValidateBinding(tt.current); err != nil {
			got = err.Error()
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}
