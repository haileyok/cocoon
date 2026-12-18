package client

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/haileyok/cocoon/oauth/oautherr"
)

const (
	metadataFor = 10 * time.Minute
	keysFor     = 5 * time.Minute
	// brokenFor is how long a document that is no good, or can't be fetched, is not asked
	// for again. An app that is just being set up should not have to wait for long.
	brokenFor = 10 * time.Second
)

// brokenLimits are what is kept of what is wrong with documents, which is short.
var brokenLimits = untrusted.Limits{Entries: 500, Bytes: 4 << 20, EntryBytes: 16 << 10}

// ErrFetchLimit is what a caller gets who has had too many documents fetched.
var ErrFetchLimit = &oautherr.Error{Code: oautherr.InvalidRequest, Description: "Rate Limit Exceeded", Status: 429, RetryAfter: "60"}

type fetchLimitKey struct{}

// WithFetchLimit has allow asked before a document is fetched for ctx. What is known, and
// what is being fetched already, needs no fetch.
func WithFetchLimit(ctx context.Context, allow func() bool) context.Context {
	return context.WithValue(ctx, fetchLimitKey{}, allow)
}

// documents are the ones of one kind that clients publish, by URL.
type documents[V any] struct {
	lifetime time.Duration
	// Anyone can ask for any number of URLs. So the documents of clients in use are kept
	// apart, where those can't push them out.
	asked, inUse *untrusted.Cache[published[V]]
	broken       *untrusted.Cache[error]

	mu       sync.Mutex
	fetching map[string]*fetching[V]
}

type published[V any] struct {
	value   V
	bytes   int
	expires time.Time
}

// fetching is a fetch that others wait for too. value and err are set once done is closed.
type fetching[V any] struct {
	waiting int
	cancel  context.CancelFunc
	done    chan struct{}
	value   V
	err     error
}

func newDocuments[V any](lifetime time.Duration) *documents[V] {
	return &documents[V]{
		lifetime: lifetime,
		asked:    untrusted.NewCache[published[V]](cacheLimits),
		inUse:    untrusted.NewCache[published[V]](cacheLimits),
		broken:   untrusted.NewCache[error](brokenLimits),
		fetching: map[string]*fetching[V]{},
	}
}

func (d *documents[V]) known(url string) (v V, err error, ok bool) {
	if doc, ok := d.inUse.Get(url); ok {
		return doc.value, nil, true
	}
	if doc, ok := d.asked.Get(url); ok {
		return doc.value, nil, true
	}
	err, ok = d.broken.Get(url)
	return v, err, ok
}

// get is the document at url. fetch gets it if it isn't known, once for all who ask
// meanwhile. Its context ends when all of them have left.
func (d *documents[V]) get(ctx context.Context, url string, fetch func(context.Context) (V, error)) (V, error) {
	if v, err, ok := d.known(url); ok {
		return v, err
	}
	d.mu.Lock()
	f := d.fetching[url]
	if f == nil {
		// It may have come since.
		if v, err, ok := d.known(url); ok {
			d.mu.Unlock()
			return v, err
		}
		if allow, ok := ctx.Value(fetchLimitKey{}).(func() bool); ok && !allow() {
			d.mu.Unlock()
			var none V
			return none, ErrFetchLimit
		}
		f = &fetching[V]{done: make(chan struct{})}
		var detached context.Context
		detached, f.cancel = context.WithCancel(context.WithoutCancel(ctx))
		d.fetching[url] = f
		go d.fetch(detached, url, f, fetch)
	}
	f.waiting++
	d.mu.Unlock()

	select {
	case <-f.done:
		return f.value, f.err
	case <-ctx.Done():
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if f.waiting--; f.waiting == 0 {
		f.cancel()
		// The next to ask starts anew.
		if d.fetching[url] == f {
			delete(d.fetching, url)
		}
	}
	var none V
	return none, ctx.Err()
}

func (d *documents[V]) fetch(ctx context.Context, url string, f *fetching[V], fetch func(context.Context) (V, error)) {
	defer f.cancel()
	defer func() {
		if p := recover(); p != nil { // as for a request, but no other recovers here
			f.err = fmt.Errorf("panic: %v\n%s", p, debug.Stack())
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.fetching[url] == f {
			delete(d.fetching, url)
		}
		close(f.done)
	}()
	v, err := fetch(ctx)
	switch {
	case err == nil:
		kept, n := untrusted.Compact(v)
		d.asked.Put(url, published[V]{kept, n, time.Now().Add(d.lifetime)}, n, d.lifetime)
	case ctx.Err() == nil: // or it says nothing about the document
		kept := shortError(err)
		d.broken.Put(url, kept, 2*len(kept.Error()), brokenFor)
	}
	f.value, f.err = v, err
}

// use keeps the document at url, if it is known, with those of clients in use, for as
// long as it would have been.
func (d *documents[V]) use(url string) {
	if _, ok := d.inUse.Get(url); ok {
		return
	}
	if doc, ok := d.asked.Get(url); ok {
		d.inUse.Put(url, doc, doc.bytes, time.Until(doc.expires))
		d.asked.Remove(url)
	}
}
