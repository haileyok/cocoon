package scopes

import (
	"context"
	"errors"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/haileyok/cocoon/internal/untrusted"
)

// maxErrorText is the most of an error's text that is kept and logged. It can repeat
// what another server says.
const maxErrorText = 1000

// lookupLimits are what a lookupCache keeps. The largest permission set known
// (app.bsky.authFullApp) takes 6.6 KB as JSON.
var lookupLimits = untrusted.Limits{Entries: 2000, Bytes: 16 << 20, EntryBytes: 128 << 10}

// lookupCache keeps the answers for names of lexicons and their authorities. An answer
// that had to go only has to be looked up again.
type lookupCache struct {
	answers *untrusted.Cache[lookupAnswer]
	mu      sync.Mutex
	running map[string]*runningLookup
}

type lookupAnswer struct {
	value any
	err   error
}

// runningLookup is a lookup that somebody waits for.
type runningLookup struct {
	callers int
	stop    context.CancelFunc
	done    chan struct{}
	answer  lookupAnswer // once done is closed
}

func newLookupCache() *lookupCache {
	return &lookupCache{answers: untrusted.NewCache[lookupAnswer](lookupLimits), running: map[string]*runningLookup{}}
}

// lookup is what c has for name, or what find says, which c keeps: for hitTTL what
// was found, for missTTL a failure. Callers with the same name share one find, whose
// context ends only when all of them have left.
func lookup[V any](ctx context.Context, c *lookupCache, name string, hitTTL, missTTL time.Duration, find func(context.Context) (V, error)) (V, error) {
	a := c.get(ctx, name, hitTTL, missTTL, func(ctx context.Context) (any, any, int, error) {
		v, err := find(ctx)
		if err != nil {
			return nil, nil, 0, err
		}
		kept, n := untrusted.Compact(v)
		return v, kept, n, nil
	})
	v, _ := a.value.(V)
	return v, a.err
}

// get is lookup for any type. What find returns is the value, a copy that can be kept,
// and how much memory that takes.
func (c *lookupCache) get(ctx context.Context, name string, hitTTL, missTTL time.Duration, find func(context.Context) (v, kept any, n int, err error)) lookupAnswer {
	c.mu.Lock()
	if a, ok := c.answers.Get(name); ok {
		c.mu.Unlock()
		return a
	}
	l := c.running[name]
	if l == nil {
		finding, stop := context.WithCancel(context.WithoutCancel(ctx))
		l = &runningLookup{stop: stop, done: make(chan struct{})}
		c.running[name] = l
		go func() {
			defer stop()
			v, kept, n, err := withoutPanic(finding, name, find)
			if err != nil {
				if text := err.Error(); len(text) > maxErrorText {
					err = errors.New(untrusted.ShortText(text, maxErrorText))
				}
			}
			l.answer = lookupAnswer{value: v, err: err}
			c.mu.Lock()
			defer c.mu.Unlock()
			if err == nil {
				c.answers.Put(name, lookupAnswer{value: kept}, n, hitTTL)
			} else if finding.Err() == nil { // that all left says nothing about the name
				// Only the text: what else is in an error can be of any size.
				c.answers.Put(name, lookupAnswer{err: errors.New(err.Error())}, len(err.Error()), missTTL)
			}
			if c.running[name] == l {
				delete(c.running, name)
			}
			close(l.done)
		}()
	}
	l.callers++
	c.mu.Unlock()
	select {
	case <-l.done:
		return l.answer
	case <-ctx.Done():
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if l.callers--; l.callers == 0 {
		l.stop()
		if c.running[name] == l {
			delete(c.running, name)
		}
	}
	return lookupAnswer{err: ctx.Err()}
}

// errLookupPanic can get into an answer, so it says no more.
var errLookupPanic = errors.New("the lookup failed")

// withoutPanic is find, which runs outside of any request: nothing else would recover
// a panic there.
func withoutPanic(ctx context.Context, name string, find func(context.Context) (v, kept any, n int, err error)) (v, kept any, n int, err error) {
	defer func() {
		if p := recover(); p != nil {
			slog.Default().Error("panic in a lookup", "name", name, "panic", p, "stack", string(debug.Stack()))
			v, kept, err = nil, nil, errLookupPanic
		}
	}()
	return find(ctx)
}
