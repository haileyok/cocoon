package dpop

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// ErrReplayCacheFull is returned when recording an identifier would exceed a
// replay cache's capacity: its pool's cap, or its namespace's share of the
// pool. The credential is refused rather than a live entry forgotten.
var ErrReplayCacheFull = errors.New("replay cache is full")

// replayBucketWidth is the span of expiry times one bucket holds. A bucket is
// dropped whole once every expiry in it has passed.
const replayBucketWidth = 10 * time.Second

type replayDigest = [sha256.Size]byte

// ReplayLimits caps one pool of a ReplayCache.
type ReplayLimits struct {
	// Max is the most entries the pool may hold.
	Max int
	// MaxPerNamespace is the most entries one namespace may hold in the
	// pool, so that one client or account can only exhaust its own share.
	MaxPerNamespace int
}

// replayNamespace counts one (pool, namespace) pair's live entries. Entries
// point at it, so a namespace's name is stored once, not per entry. Of the name
// only a digest is kept, so that all take the same.
type replayNamespace struct {
	pool  int
	name  replayDigest
	count int
}

type replayEntry struct {
	exp int64 // unix ns
	ns  *replayNamespace
}

type replayBucket struct {
	entries map[replayDigest]replayEntry
	counts  map[*replayNamespace]int
}

type replayNamespaceKey struct {
	pool int
	name replayDigest
}

// ReplayCache remembers single-use identifiers (DPoP proof and client
// assertion jtis) for as long as the credential carrying them could still be
// accepted.
//
// A live entry is never evicted: an LRU would let anyone who can mint valid
// credentials flush a victim's jti and replay a captured credential. When a
// pool or namespace is at its cap, new identifiers are refused instead (fail
// closed).
//
// Identifiers are unique across the whole cache, but capacity is accounted
// per pool (for example, PAR and token requests), so filling one pool cannot
// refuse requests of another, and per namespace within a pool (a client or
// an account), so one namespace can only exhaust its own share.
//
// Entries are grouped into buckets by expiry time, replayBucketWidth wide,
// each its own map. Expiry drops whole buckets, costing O(buckets +
// namespaces in them) rather than O(entries), and returns their memory
// rather than keeping it in a map that never shrinks. Each entry keeps its
// exact expiry, so a key is reusable exactly when its TTL has passed, even
// while its bucket remains. Keys are stored as SHA-256 digests, so an entry's
// size does not depend on the length of the jti.
type ReplayCache struct {
	mu         sync.Mutex
	limits     []ReplayLimits
	buckets    map[int64]*replayBucket // expiry/width -> bucket
	poolCount  []int
	namespaces map[replayNamespaceKey]*replayNamespace
	now        func() time.Time
}

// NewReplayCache returns a cache with one pool per ReplayLimits.
func NewReplayCache(pools ...ReplayLimits) *ReplayCache {
	if len(pools) == 0 {
		panic("dpop: a replay cache needs at least one pool")
	}
	return &ReplayCache{
		limits:     pools,
		buckets:    make(map[int64]*replayBucket),
		poolCount:  make([]int, len(pools)),
		namespaces: make(map[replayNamespaceKey]*replayNamespace),
		now:        time.Now,
	}
}

func replayKeyDigest(key string) replayDigest {
	h := sha256.New()
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(key)))
	h.Write(n[:])
	h.Write([]byte(key))
	var d replayDigest
	h.Sum(d[:0])
	return d
}

// Unique records key until ttl has elapsed and reports whether it was unused
// anywhere in the cache. The entry counts against pool and, within it,
// namespace. It returns ErrReplayCacheFull, and records nothing, when either
// is at capacity.
func (r *ReplayCache) Unique(pool int, namespace, key string, ttl time.Duration) (bool, error) {
	if ttl < time.Second {
		ttl = time.Second
	}
	digest, name := replayKeyDigest(key), replayKeyDigest(namespace)

	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now().UnixNano()
	r.dropExpiredBuckets(now)

	for _, b := range r.buckets {
		if e, ok := b.entries[digest]; ok {
			if now < e.exp {
				return false, nil
			}
			// Expired, though its bucket is not yet due: forget it here so
			// it is not counted twice once re-recorded.
			delete(b.entries, digest)
			r.release(b, e.ns, 1)
		}
	}

	lim := r.limits[pool]
	if r.poolCount[pool] >= lim.Max {
		return false, ErrReplayCacheFull
	}
	nk := replayNamespaceKey{pool, name}
	ns := r.namespaces[nk]
	if ns != nil && ns.count >= lim.MaxPerNamespace {
		return false, ErrReplayCacheFull
	}
	if ns == nil {
		ns = &replayNamespace{pool: pool, name: name}
		r.namespaces[nk] = ns
	}

	exp := now + int64(ttl)
	idx := exp / int64(replayBucketWidth)
	b := r.buckets[idx]
	if b == nil {
		b = &replayBucket{entries: make(map[replayDigest]replayEntry), counts: make(map[*replayNamespace]int)}
		r.buckets[idx] = b
	}
	b.entries[digest] = replayEntry{exp: exp, ns: ns}
	b.counts[ns]++
	ns.count++
	r.poolCount[pool]++
	return true, nil
}

// Len returns the number of entries held in pool.
func (r *ReplayCache) Len(pool int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.poolCount[pool]
}

// release forgets n of ns's entries held in bucket b.
func (r *ReplayCache) release(b *replayBucket, ns *replayNamespace, n int) {
	if b.counts[ns] -= n; b.counts[ns] <= 0 {
		delete(b.counts, ns)
	}
	ns.count -= n
	r.poolCount[ns.pool] -= n
	if ns.count <= 0 {
		delete(r.namespaces, replayNamespaceKey{ns.pool, ns.name})
	}
}

// dropExpiredBuckets drops every bucket whose expiry span has ended. Bucket
// idx holds expiries below (idx+1)*width.
func (r *ReplayCache) dropExpiredBuckets(now int64) {
	cur := now / int64(replayBucketWidth)
	for idx, b := range r.buckets {
		if idx < cur {
			for ns, n := range b.counts {
				r.release(b, ns, n)
			}
			delete(r.buckets, idx)
		}
	}
}
