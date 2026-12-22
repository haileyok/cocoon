package dpop

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"sync"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/oauth/constants"
)

// Nonce makes the nonces that DPoP proofs must carry. Each has a number, its
// generation. Those before, at and after the current one are accepted.
type Nonce struct {
	rotationInterval time.Duration
	secret           []byte

	// Generations count on from the time at the start by a clock that nobody can
	// set back. Otherwise nonces would be accepted again whose proofs are
	// forgotten.
	start   time.Time
	elapsed func() time.Duration

	mu sync.Mutex

	counter int64
	prev    string
	curr    string
	next    string
}

type NonceArgs struct {
	RotationInterval time.Duration
	Secret           []byte
}

func NewNonce(args NonceArgs) *Nonce {
	if args.RotationInterval == 0 || args.RotationInterval > constants.NonceMaxRotationInterval {
		args.RotationInterval = constants.NonceMaxRotationInterval
	}

	if args.Secret == nil {
		args.Secret = helpers.RandomBytes(constants.NonceSecretByteLength)
	}

	start := time.Now()
	n := &Nonce{
		rotationInterval: args.RotationInterval,
		secret:           args.Secret,
		start:            start,
		elapsed:          func() time.Duration { return time.Since(start) }, // monotonic
	}

	n.counter = n.currentCounter()
	n.prev = n.compute(n.counter - 1)
	n.curr = n.compute(n.counter)
	n.next = n.compute(n.counter + 1)

	return n
}

func (n *Nonce) currentCounter() int64 {
	return (n.start.UnixNano() + int64(n.elapsed())) / int64(n.rotationInterval)
}

func (n *Nonce) compute(counter int64) string {
	h := hmac.New(sha256.New, n.secret)
	counterBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(counterBytes, uint64(counter))
	h.Write(counterBytes)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (n *Nonce) rotate() {
	counter := n.currentCounter()
	diff := counter - n.counter

	switch diff {
	case 0:
	// counter == n.counter, do nothing
	case 1:
		n.prev = n.curr
		n.curr = n.next
		n.next = n.compute(counter + 1)
	case 2:
		n.prev = n.next
		n.curr = n.compute(counter)
		n.next = n.compute(counter + 1)
	default:
		n.prev = n.compute(counter - 1)
		n.curr = n.compute(counter)
		n.next = n.compute(counter + 1)
	}

	n.counter = counter
}

func (n *Nonce) NextNonce() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.rotate()
	return n.next
}

// Check returns nonce's generation, or false if it isn't accepted.
func (n *Nonce) Check(nonce string) (gen int64, ok bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.rotate()
	switch nonce {
	case n.prev:
		return n.counter - 1, true
	case n.curr:
		return n.counter, true
	case n.next:
		return n.counter + 1, true
	}
	return 0, false
}

// oldest is the first generation whose nonce is accepted.
func (n *Nonce) oldest() int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.rotate()
	return n.counter - 1
}
