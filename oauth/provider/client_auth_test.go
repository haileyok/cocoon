package provider

import (
	"errors"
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
		{"exp too large for an int64", new(1e300), maxWindow, maxWindow + time.Second},
		// Expired by less than the skew: still accepted, so still remembered
		// until exp+skew.
		{"exp inside skew window", f(-10 * time.Second), constants.ClientAssertionClockSkew - 10*time.Second, constants.ClientAssertionClockSkew - 9*time.Second},
		// Expired beyond the skew: the assertion is rejected before the replay
		// check; the TTL is non-positive and consumeAssertion clamps it to a second.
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

// A client assertion is refused a second time for as long as it is accepted, at PAR and at
// the token endpoint, and another client may use the same jti.
func TestAssertionIsRememberedWhileAccepted(t *testing.T) {
	const client, issuer = "https://app.example/client.json", "https://pds.example.com"
	for _, tt := range []struct {
		name     string
		iat, exp int64 // from the first use; exp 0 means none
		lasts    time.Duration
	}{
		{"as the official client makes them", 0, 60, 61 * time.Second}, // by its iat
		{"without exp", 0, 0, 61 * time.Second},
		{"by a clock that is 30 s fast", 30, 0, 91 * time.Second},
		{"short", 0, 10, 40 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for start := int64(1_700_000_010); start < 1_700_000_040; start += 7 { // half minutes begin at 1_700_000_010
				p := NewProvider(Args{Hostname: "pds.example.com"})
				now := time.Unix(start, 0)
				p.now = func() time.Time { return now }
				claims := map[string]any{"iss": client, "sub": client, "aud": issuer, "jti": "1", "iat": float64(start + tt.iat)}
				auth := &ClientAuth{Method: "private_key_jwt", Jti: "1"}
				if tt.exp != 0 {
					exp := float64(start + tt.exp)
					claims["exp"], auth.Exp = exp, &exp
				}
				if err := p.ConsumeParAssertion(client, auth); err != nil {
					t.Fatal(err)
				}
				if err := p.ConsumeTokenAssertion("https://other.example/client.json", auth); err != nil {
					t.Fatalf("another client's assertion with the same jti: %v", err)
				}
				accepted := time.Duration(0)
				for ; checkAssertionClaims(claims, client, issuer, now) == nil; now = now.Add(time.Second) {
					accepted += time.Second
					if err := p.ConsumeTokenAssertion(client, auth); !errors.Is(err, ErrClientAssertionReplayed) {
						t.Fatalf("a used assertion %v later: %v, want ErrClientAssertionReplayed", now.Sub(time.Unix(start, 0)), err)
					}
				}
				if accepted != tt.lasts {
					t.Fatalf("accepted for %v, want %v", accepted, tt.lasts)
				}
			}
		})
	}
}
