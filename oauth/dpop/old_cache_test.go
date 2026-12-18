package dpop

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"
)

// The replay cache as it was before entries went by generations, the model for
// TestReplayCacheAgainstOld.

// oldBucketWidth is the span of expiry times one bucket holds. A bucket is
// dropped whole once every expiry in it has passed.
const oldBucketWidth = 10 * time.Second

type oldDigest = [sha256.Size]byte

// oldNamespace counts one (pool, namespace) pair's live entries. Entries
// point at it, so a namespace's name is stored once, not per entry.
type oldNamespace struct {
	pool  int
	name  string
	count int
}

type oldEntry struct {
	exp int64 // unix ns
	ns  *oldNamespace
}

type oldBucket struct {
	entries map[oldDigest]oldEntry
	counts  map[*oldNamespace]int
}

type oldNamespaceKey struct {
	pool int
	name string
}

type oldReplayCache struct {
	mu         sync.Mutex
	limits     []ReplayLimits
	buckets    map[int64]*oldBucket // expiry/width -> bucket
	poolCount  []int
	namespaces map[oldNamespaceKey]*oldNamespace
	now        func() time.Time
}

// newOldReplayCache returns a cache with one pool per ReplayLimits.
func newOldReplayCache(pools ...ReplayLimits) *oldReplayCache {
	if len(pools) == 0 {
		panic("dpop: a replay cache needs at least one pool")
	}
	return &oldReplayCache{
		limits:     pools,
		buckets:    make(map[int64]*oldBucket),
		poolCount:  make([]int, len(pools)),
		namespaces: make(map[oldNamespaceKey]*oldNamespace),
		now:        time.Now,
	}
}

func oldKeyDigest(key string) oldDigest {
	h := sha256.New()
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(key)))
	h.Write(n[:])
	h.Write([]byte(key))
	var d oldDigest
	h.Sum(d[:0])
	return d
}

// Unique records key until ttl has elapsed and reports whether it was unused
// anywhere in the cache. The entry counts against pool and, within it,
// namespace. It returns ErrReplayCacheFull, and records nothing, when either
// is at capacity.
func (r *oldReplayCache) Unique(pool int, namespace, key string, ttl time.Duration) (bool, error) {
	if ttl < time.Second {
		ttl = time.Second
	}
	digest := oldKeyDigest(key)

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
	nk := oldNamespaceKey{pool, namespace}
	ns := r.namespaces[nk]
	if ns != nil && ns.count >= lim.MaxPerNamespace {
		return false, ErrReplayCacheFull
	}
	if ns == nil {
		ns = &oldNamespace{pool: pool, name: namespace}
		r.namespaces[nk] = ns
	}

	exp := now + int64(ttl)
	idx := exp / int64(oldBucketWidth)
	b := r.buckets[idx]
	if b == nil {
		b = &oldBucket{entries: make(map[oldDigest]oldEntry), counts: make(map[*oldNamespace]int)}
		r.buckets[idx] = b
	}
	b.entries[digest] = oldEntry{exp: exp, ns: ns}
	b.counts[ns]++
	ns.count++
	r.poolCount[pool]++
	return true, nil
}

// release forgets n of ns's entries held in bucket b.
func (r *oldReplayCache) release(b *oldBucket, ns *oldNamespace, n int) {
	if b.counts[ns] -= n; b.counts[ns] <= 0 {
		delete(b.counts, ns)
	}
	ns.count -= n
	r.poolCount[ns.pool] -= n
	if ns.count <= 0 {
		delete(r.namespaces, oldNamespaceKey{ns.pool, ns.name})
	}
}

// dropExpiredBuckets drops every bucket whose expiry span has ended. Bucket
// idx holds expiries below (idx+1)*width.
func (r *oldReplayCache) dropExpiredBuckets(now int64) {
	cur := now / int64(oldBucketWidth)
	for idx, b := range r.buckets {
		if idx < cur {
			for ns, n := range b.counts {
				r.release(b, ns, n)
			}
			delete(r.buckets, idx)
		}
	}
}
