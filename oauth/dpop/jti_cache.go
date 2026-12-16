package dpop

import (
	"crypto/sha256"
	"errors"
	"sync"
	"time"
)

// ErrReplayCacheFull is returned when a replay cache holds its maximum number
// of entries. The credential is refused rather than a live entry forgotten.
var ErrReplayCacheFull = errors.New("replay cache is full")

// replayBucketWidth is the span of expiry times one bucket holds. A bucket is
// dropped whole once every expiry in it has passed.
const replayBucketWidth = 10 * time.Second

type replayDigest = [sha256.Size]byte

// ReplayCache remembers single-use identifiers (DPoP proof and client
// assertion jtis) for as long as the credential carrying them could still be
// accepted.
//
// A live entry is never evicted: an LRU would let anyone who can mint valid
// credentials flush a victim's jti and replay a captured credential. At
// maxEntries new identifiers are refused instead (fail closed).
//
// Entries are grouped into buckets by expiry time, replayBucketWidth wide,
// each its own map. Expiry drops whole buckets, so it costs O(buckets), not
// O(entries), and the memory of an expired bucket is returned rather than
// kept by a map that never shrinks. With TTLs of a few minutes there are a
// few dozen buckets at most, so Unique, including a refusal when full, does
// a bounded amount of work regardless of how many entries are held. Each
// entry keeps its exact expiry, so a key is reusable exactly when its TTL
// has passed, even while its bucket remains. Keys are stored as SHA-256
// digests, so an entry's size does not depend on the length of the jti.
type ReplayCache struct {
	mu         sync.Mutex
	buckets    map[int64]map[replayDigest]int64 // expiry/width -> digest -> expiry (unix ns)
	count      int                              // entries across all buckets
	maxEntries int
	now        func() time.Time
}

func NewReplayCache(maxEntries int) *ReplayCache {
	return &ReplayCache{
		buckets:    make(map[int64]map[replayDigest]int64),
		maxEntries: maxEntries,
		now:        time.Now,
	}
}

// Unique records key until ttl has elapsed and reports whether it was unused.
// It returns ErrReplayCacheFull, and records nothing, when the cache is at
// capacity.
func (r *ReplayCache) Unique(key string, ttl time.Duration) (bool, error) {
	if ttl < time.Second {
		ttl = time.Second
	}
	digest := sha256.Sum256([]byte(key))

	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now().UnixNano()
	r.dropExpiredBuckets(now)

	for _, b := range r.buckets {
		if exp, ok := b[digest]; ok {
			if now < exp {
				return false, nil
			}
			// Expired, though its bucket is not yet due: forget it here so
			// it is not counted twice once re-recorded.
			delete(b, digest)
			r.count--
		}
	}

	if r.count >= r.maxEntries {
		return false, ErrReplayCacheFull
	}

	exp := now + int64(ttl)
	idx := exp / int64(replayBucketWidth)
	b := r.buckets[idx]
	if b == nil {
		b = make(map[replayDigest]int64)
		r.buckets[idx] = b
	}
	b[digest] = exp
	r.count++
	return true, nil
}

// Len returns the number of entries held.
func (r *ReplayCache) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

// dropExpiredBuckets drops every bucket whose expiry span has ended. Bucket
// idx holds expiries below (idx+1)*width.
func (r *ReplayCache) dropExpiredBuckets(now int64) {
	cur := now / int64(replayBucketWidth)
	for idx, b := range r.buckets {
		if idx < cur {
			r.count -= len(b)
			delete(r.buckets, idx)
		}
	}
}
