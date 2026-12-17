package server

import (
	"context"
	"sync"
)

// keyedLocks is one mutex per key, kept only while in use, so keys may come
// from requests. The zero value is ready.
type keyedLocks struct {
	mu   sync.Mutex
	held map[string]*keyedLock
}

type keyedLock struct {
	ch    chan struct{} // holds a token while locked
	users int           // the holder and those waiting
}

// lock waits for key's lock until ctx is done, and returns what releases it.
func (l *keyedLocks) lock(ctx context.Context, key string) (func(), error) {
	k := l.use(key)
	select {
	case k.ch <- struct{}{}:
		return func() { <-k.ch; l.drop(key, k) }, nil
	case <-ctx.Done():
		l.drop(key, k)
		return nil, ctx.Err()
	}
}

// tryLock is lock without the wait.
func (l *keyedLocks) tryLock(key string) (func(), bool) {
	k := l.use(key)
	select {
	case k.ch <- struct{}{}:
		return func() { <-k.ch; l.drop(key, k) }, true
	default:
		l.drop(key, k)
		return nil, false
	}
}

func (l *keyedLocks) use(key string) *keyedLock {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := l.held[key]
	if k == nil {
		k = &keyedLock{ch: make(chan struct{}, 1)}
		if l.held == nil {
			l.held = map[string]*keyedLock{}
		}
		l.held[key] = k
	}
	k.users++
	return k
}

func (l *keyedLocks) drop(key string, k *keyedLock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if k.users--; k.users == 0 {
		delete(l.held, key)
	}
}
