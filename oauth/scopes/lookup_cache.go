package scopes

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	// A lookupCache keeps this many answers, and this much of them in all.
	lookupCacheEntries = 2000
	lookupCacheBytes   = 16 << 20
	// An answer larger than this is used but not kept, so that no few push out all
	// others. The largest permission set known (app.bsky.authFullApp) takes 6.6 KB
	// as JSON.
	lookupMaxBytes = 128 << 10
	// lookupEntryBytes is about what an entry takes beside its name and its answer.
	lookupEntryBytes = 250
	// lookupSweep is how often the cache drops what has run out.
	lookupSweep = time.Minute
	// maxErrorText is the most of an error's text that is kept and logged. It can
	// repeat what another server says.
	maxErrorText = 1000
)

// lookupCache keeps the answers for names of lexicons and their authorities. They
// come from other servers and can be of any size, so it is limited in bytes too. The
// least recently used goes first. An answer that had to go only has to be looked up
// again.
type lookupCache struct {
	mu      sync.Mutex
	answers *simplelru.LRU[string, lookupAnswer]
	bytes   int
	sweeper *time.Timer // nil while there is nothing to drop
}

type lookupAnswer struct {
	value   any
	err     error
	bytes   int
	expires time.Time
}

func newLookupCache() *lookupCache {
	c := &lookupCache{}
	// It only refuses a size below 1.
	c.answers, _ = simplelru.NewLRU(lookupCacheEntries, func(_ string, a lookupAnswer) { c.bytes -= a.bytes })
	return c
}

// lookup is what c has for name, or what find says, which c keeps: for hitTTL what
// was found, for missTTL a failure.
func lookup[V any](ctx context.Context, c *lookupCache, name string, hitTTL, missTTL time.Duration, find func() (V, error)) (V, error) {
	if a, ok := c.get(name); ok {
		v, _ := a.value.(V)
		return v, a.err
	}
	v, err := find()
	if err == nil {
		c.put(name, lookupAnswer{value: v}, hitTTL)
		return v, nil
	}
	if text := err.Error(); len(text) > maxErrorText {
		err = errors.New(shortText(text, maxErrorText))
	}
	// That the caller left or ran out of time says nothing about the name.
	if ctx.Err() == nil {
		// Only the text: what else is in an error can be of any size.
		c.put(name, lookupAnswer{err: errors.New(err.Error())}, missTTL)
	}
	return v, err
}

func (c *lookupCache) get(name string) (lookupAnswer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a, ok := c.answers.Get(name)
	return a, ok && time.Now().Before(a.expires)
}

func (c *lookupCache) put(name string, a lookupAnswer, ttl time.Duration) {
	a.expires = time.Now().Add(ttl)
	a.bytes = lookupEntryBytes + len(name)
	if a.err != nil {
		a.bytes += len(a.err.Error())
	} else {
		kept, n := compactCopy(reflect.ValueOf(a.value))
		a.value = kept.Interface()
		a.bytes += n
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.answers.Remove(name)
	if a.bytes > lookupMaxBytes {
		return
	}
	if c.answers.Len() >= lookupCacheEntries || c.bytes+a.bytes > lookupCacheBytes {
		c.dropExpired()
	}
	c.answers.Add(name, a)
	c.bytes += a.bytes
	for c.bytes > lookupCacheBytes {
		c.answers.RemoveOldest()
	}
	if c.sweeper == nil {
		c.sweeper = time.AfterFunc(lookupSweep, c.sweep)
	}
}

func (c *lookupCache) sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropExpired()
	if c.answers.Len() == 0 {
		c.sweeper = nil
		return
	}
	c.sweeper.Reset(lookupSweep)
}

func (c *lookupCache) dropExpired() {
	now := time.Now()
	for _, name := range c.answers.Keys() {
		if a, _ := c.answers.Peek(name); !now.Before(a.expires) {
			c.answers.Remove(name)
		}
	}
}

// compactCopy is a deep copy of v, and about how much memory it leads to, without v
// itself. The caches keep copies because a short string can be a part of a long one,
// and a map can have been made for far more than is in it.
func compactCopy(v reflect.Value) (reflect.Value, int) {
	switch v.Kind() {
	case reflect.String:
		return reflect.ValueOf(strings.Clone(v.String())).Convert(v.Type()), (v.Len() + 7) &^ 7
	case reflect.Pointer:
		if v.IsNil() {
			return v, 0
		}
		elem, n := compactCopy(v.Elem())
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(elem)
		return out, n + int(v.Type().Elem().Size())
	case reflect.Slice:
		if v.IsNil() {
			return v, 0
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		n := v.Len() * int(v.Type().Elem().Size())
		for i := range v.Len() {
			elem, more := compactCopy(v.Index(i))
			out.Index(i).Set(elem)
			n += more
		}
		return out, n
	case reflect.Map:
		if v.IsNil() {
			return v, 0
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		// A map has room for 8 entries at least, and is about half full when large.
		n := max(8, 2*v.Len()) * int(v.Type().Key().Size()+v.Type().Elem().Size())
		for k, e := range v.Seq2() {
			key, more := compactCopy(k)
			elem, evenMore := compactCopy(e)
			out.SetMapIndex(key, elem)
			n += more + evenMore
		}
		return out, n
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		n := 0
		for i := range v.NumField() {
			field, more := compactCopy(v.Field(i))
			out.Field(i).Set(field)
			n += more
		}
		return out, n
	}
	return v, 0
}

// shortText is s, or its beginning if it has more than n bytes, up to the last
// whole character.
func shortText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}
