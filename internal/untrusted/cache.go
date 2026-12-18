// Package untrusted has what the server needs to take in what other servers send
// without giving them much of its memory.
package untrusted

import (
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	// entryBytes is about what an entry takes beside its name and its value.
	entryBytes = 250
	// sweepEvery is how often a cache drops what has run out.
	sweepEvery = time.Minute
)

// Limits are the most a Cache keeps.
type Limits struct {
	Entries int
	Bytes   int // in all
	// EntryBytes is the most for one entry. A larger one isn't kept, so that a
	// few can't push out all others.
	EntryBytes int
}

// Cache keeps values that come from other servers and can be of any size, so it is
// limited in bytes too. The least recently used goes first.
type Cache[V any] struct {
	limits  Limits
	mu      sync.Mutex
	entries *simplelru.LRU[string, entry[V]]
	bytes   int
	sweeper *time.Timer // nil while there is nothing to drop
}

type entry[V any] struct {
	value   V
	bytes   int
	expires time.Time
}

func NewCache[V any](limits Limits) *Cache[V] {
	c := &Cache[V]{limits: limits}
	// It only refuses a size below 1.
	c.entries, _ = simplelru.NewLRU(limits.Entries, func(_ string, e entry[V]) { c.bytes -= e.bytes })
	return c
}

func (c *Cache[V]) Get(name string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries.Get(name); ok && time.Now().Before(e.expires) {
		return e.value, true
	}
	var none V
	return none, false
}

// Put keeps v, which leads to about n bytes of memory, for ttl. It replaces what was
// kept for name, also if v is too large to be kept.
func (c *Cache[V]) Put(name string, v V, n int, ttl time.Duration) {
	// A name can be a part of a whole request.
	name = strings.Clone(name)
	e := entry[V]{value: v, bytes: entryBytes + len(name) + n, expires: time.Now().Add(ttl)}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries.Remove(name)
	if e.bytes > c.limits.EntryBytes {
		return
	}
	if c.entries.Len() >= c.limits.Entries || c.bytes+e.bytes > c.limits.Bytes {
		c.dropExpired()
	}
	c.entries.Add(name, e)
	c.bytes += e.bytes
	for c.bytes > c.limits.Bytes {
		c.entries.RemoveOldest()
	}
	if c.sweeper == nil {
		c.sweeper = time.AfterFunc(sweepEvery, c.sweep)
	}
}

func (c *Cache[V]) Remove(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries.Remove(name)
}

// Size is how many entries c has, and about how many bytes they take.
func (c *Cache[V]) Size() (entries, bytes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entries.Len(), c.bytes
}

func (c *Cache[V]) sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropExpired()
	if c.entries.Len() == 0 {
		c.sweeper = nil
		return
	}
	c.sweeper.Reset(sweepEvery)
}

func (c *Cache[V]) dropExpired() {
	now := time.Now()
	for _, name := range c.entries.Keys() {
		if e, _ := c.entries.Peek(name); !now.Before(e.expires) {
			c.entries.Remove(name)
		}
	}
}

// Compact is a deep copy of v, and about how much memory it leads to, without v
// itself. A decoded value can take more than what is in it: a short string can be a
// part of a long one, and a map can have been made for far more than it holds. V can't
// have unexported fields.
func Compact[V any](v V) (V, int) {
	out, n := compact(reflect.ValueOf(&v).Elem())
	return out.Interface().(V), n
}

func compact(v reflect.Value) (reflect.Value, int) {
	switch v.Kind() {
	case reflect.String:
		return reflect.ValueOf(strings.Clone(v.String())).Convert(v.Type()), (v.Len() + 7) &^ 7
	case reflect.Interface:
		if v.IsNil() {
			return v, 0
		}
		elem, n := compact(v.Elem())
		out := reflect.New(v.Type()).Elem()
		out.Set(elem)
		return out, n + int(elem.Type().Size())
	case reflect.Pointer:
		if v.IsNil() {
			return v, 0
		}
		elem, n := compact(v.Elem())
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
			elem, more := compact(v.Index(i))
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
			key, more := compact(k)
			elem, evenMore := compact(e)
			out.SetMapIndex(key, elem)
			n += more + evenMore
		}
		return out, n
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		n := 0
		for i := range v.NumField() {
			field, more := compact(v.Field(i))
			out.Field(i).Set(field)
			n += more
		}
		return out, n
	}
	return v, 0
}
