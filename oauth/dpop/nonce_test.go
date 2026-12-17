package dpop

import (
	"testing"
	"time"
)

// A nonce is accepted for three rotation intervals. At the default interval,
// which the server uses, that is the reference's three minutes: a client can
// retry a long upload with the nonce it was given at the start.
func TestNonceRotationInterval(t *testing.T) {
	for _, tt := range []struct{ arg, want time.Duration }{
		{0, time.Minute},
		{time.Hour, time.Minute},
		{time.Second, time.Second},
	} {
		n := NewNonce(NonceArgs{Secret: make([]byte, 32), RotationInterval: tt.arg})
		if n.rotationInterval != tt.want {
			t.Errorf("RotationInterval %v: rotates every %v, want %v", tt.arg, n.rotationInterval, tt.want)
		}
	}
}
