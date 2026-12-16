package dpop

import (
	"crypto/sha256"
	"errors"
	"sync"
	"time"
)

// ErrReplayCacheFull is returned when a replay cache holds its maximum number
// of live entries. The credential is refused rather than an entry forgotten.
var ErrReplayCacheFull = errors.New("replay cache is full")

// ReplayCache remembers single-use identifiers (DPoP proof and client
// assertion jtis) for as long as the credential carrying them could still be
// accepted.
//
// A live entry is never evicted: an LRU would let anyone who can mint valid
// credentials (any DPoP key, any self-hosted confidential client) flush a
// victim's jti and replay a captured credential. Expired entries are swept
// periodically. Memory is bounded by the rate of accepted credentials times
// their acceptance window, plus a hard cap on entries; at the cap new
// identifiers are refused (fail closed). Keys are stored as SHA-256 digests,
// so an entry's size does not depend on the length of the jti.
type ReplayCache struct {
	mu         sync.Mutex
	entries    map[[sha256.Size]byte]int64 // digest -> expiry (unix nanoseconds)
	maxEntries int
	nextSweep  time.Time
	now        func() time.Time
}

// replaySweepInterval is how often Unique sweeps expired entries.
const replaySweepInterval = 30 * time.Second

func NewReplayCache(maxEntries int) *ReplayCache {
	return &ReplayCache{
		entries:    make(map[[sha256.Size]byte]int64),
		maxEntries: maxEntries,
		now:        time.Now,
	}
}

// Unique records key until ttl has elapsed and reports whether it was unused.
// It returns ErrReplayCacheFull, and records nothing, when the cache is at
// capacity with live entries.
func (r *ReplayCache) Unique(key string, ttl time.Duration) (bool, error) {
	if ttl < time.Second {
		ttl = time.Second
	}
	digest := sha256.Sum256([]byte(key))

	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	if !now.Before(r.nextSweep) {
		r.sweep(now)
	}

	if exp, ok := r.entries[digest]; ok && now.UnixNano() < exp {
		return false, nil
	}

	if len(r.entries) >= r.maxEntries {
		r.sweep(now)
		if len(r.entries) >= r.maxEntries {
			return false, ErrReplayCacheFull
		}
	}

	r.entries[digest] = now.Add(ttl).UnixNano()
	return true, nil
}

// Len returns the number of entries held, expired or not.
func (r *ReplayCache) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.entries)
}

func (r *ReplayCache) sweep(now time.Time) {
	n := now.UnixNano()
	for k, exp := range r.entries {
		if n >= exp {
			delete(r.entries, k)
		}
	}
	r.nextSweep = now.Add(replaySweepInterval)
}
