package client

import (
	"context"
	"fmt"
	"runtime/debug"
	"slices"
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

// inUseLimits are for the documents of clients in use. Real ones take a few KB. With the
// most for each there is still room for all.
var inUseLimits = untrusted.Limits{Entries: 500, Bytes: 16 << 20, EntryBytes: 32 << 10}

const (
	// clientsPerAccount is how many clients' documents an account can have kept apart.
	// More than 60 accounts have to work together to push out another's.
	clientsPerAccount = 8
	maxURLInUse       = 2000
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
	// usedBy has the URLs in inUse by the account that brought them there, the last one last.
	usedBy map[string][]string
}

type published[V any] struct {
	value   V
	bytes   int
	expires time.Time
	account string // that uses it, if it is in use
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
		inUse:    untrusted.NewCache[published[V]](inUseLimits),
		broken:   untrusted.NewCache[error](brokenLimits),
		fetching: map[string]*fetching[V]{},
		usedBy:   map[string][]string{},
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
		d.asked.Put(url, published[V]{value: kept, bytes: n, expires: time.Now().Add(d.lifetime)}, n, d.lifetime)
	case ctx.Err() == nil: // or it says nothing about the document
		kept := shortError(err)
		d.broken.Put(url, kept, 2*len(kept.Error()), brokenFor)
	}
	f.value, f.err = v, err
}

// use keeps the document at url, if it is known, with those of clients in use, for as
// long as it would have been. An account that uses more than a few takes the place of its
// own there.
func (d *documents[V]) use(url, account string) {
	if _, ok := d.inUse.Get(url); ok || len(url) > maxURLInUse {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	doc, ok := d.asked.Get(url)
	if !ok {
		return
	}
	urls := d.stillUsedBy(account) // before url is there again
	doc.account = account
	d.keep(d.inUse, url, doc)
	if _, ok := d.inUse.Get(url); !ok {
		return // too large
	}
	d.asked.Remove(url)

	urls = append(urls, url)
	if len(urls) > clientsPerAccount {
		// Others may use it too. So it isn't forgotten, and theirs when they do.
		if doc, ok := d.inUse.Get(urls[0]); ok {
			d.keep(d.asked, urls[0], doc)
			d.inUse.Remove(urls[0])
		}
		urls = urls[1:]
	}
	d.usedBy[account] = urls
	if len(d.usedBy) > 2*inUseLimits.Entries {
		for account := range d.usedBy {
			if d.usedBy[account] = d.stillUsedBy(account); len(d.usedBy[account]) == 0 {
				delete(d.usedBy, account)
			}
		}
	}
}

func (d *documents[V]) keep(in *untrusted.Cache[published[V]], url string, doc published[V]) {
	in.Put(url, doc, doc.bytes, time.Until(doc.expires))
}

// stillUsedBy is what is left of the account's in usedBy.
func (d *documents[V]) stillUsedBy(account string) []string {
	return slices.DeleteFunc(d.usedBy[account], func(url string) bool {
		doc, ok := d.inUse.Get(url)
		return !ok || doc.account != account
	})
}
