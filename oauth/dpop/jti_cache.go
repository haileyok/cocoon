package dpop

import (
	"sync"
	"time"

	cache "github.com/go-pkgz/expirable-cache/v3"
	"github.com/haileyok/cocoon/oauth/constants"
)

type jtiCache struct {
	mu    sync.Mutex
	cache cache.Cache[string, bool]
}

func newJTICache(size int) *jtiCache {
	cache := cache.NewCache[string, bool]().WithTTL(24 * time.Hour).WithLRU().WithTTL(constants.JTITtl).WithMaxKeys(size)
	return &jtiCache{
		cache: cache,
		mu:    sync.Mutex{},
	}
}

func (c *jtiCache) add(jti string) bool {
	return c.addWithTTL(jti, 0)
}

// addWithTTL records jti for ttl (0 means the cache-wide TTL) and reports
// whether it was already present.
func (c *jtiCache) addWithTTL(jti string, ttl time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Add reports whether an entry was evicted, not whether jti was already present.
	if c.cache.Contains(jti) {
		return true
	}
	c.cache.Set(jti, true, ttl)
	return false
}

// ReplayCache is a bounded set of single-use identifiers, each remembered for
// as long as the credential carrying it could still be accepted. It shares
// the DPoP jti cache's implementation but not its entries, so one kind of
// credential cannot crowd out the other.
type ReplayCache struct {
	c *jtiCache
}

func NewReplayCache(size int) *ReplayCache {
	return &ReplayCache{c: newJTICache(size)}
}

// Unique records key for ttl and reports whether it had not been seen before.
func (r *ReplayCache) Unique(key string, ttl time.Duration) bool {
	if ttl < time.Second {
		ttl = time.Second
	}
	return !r.c.addWithTTL(key, ttl)
}
