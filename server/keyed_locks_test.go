package server

import (
	"context"
	"sync"
	"testing"
	"time"
)

// locked reports whether someone holds key's lock.
func (l *keyedMutexes) locked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := l.held[key]
	if k == nil {
		return false
	}
	if k.mu.TryLock() {
		k.mu.Unlock()
		return false
	}
	return true
}

// keys returns the keys whose locks are held or waited for.
func (l *keyedMutexes) keys() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var keys []string
	for key := range l.held {
		keys = append(keys, key)
	}
	return keys
}

func TestKeyedMutexes(t *testing.T) {
	var l keyedMutexes
	unlock := l.lock("a")
	l.lock("b")() // one key's lock doesn't hold up another's
	if !l.locked("a") || l.locked("b") {
		t.Fatalf("a locked: %t, b locked: %t", l.locked("a"), l.locked("b"))
	}
	unlock()
	if keys := l.keys(); len(keys) != 0 {
		t.Fatalf("locks are left for %v", keys)
	}

	// A lock dropped while others come and go would let two of them in.
	counts := map[string]*int{"a": new(int), "b": new(int)}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 2000 {
				for key, n := range counts {
					unlock := l.lock(key)
					*n++
					unlock()
				}
			}
		})
	}
	wg.Wait()
	for key, n := range counts {
		if *n != 16000 {
			t.Errorf("%s was counted to %d, want 16000: two held its lock at once", key, *n)
		}
	}
	if keys := l.keys(); len(keys) != 0 {
		t.Fatalf("locks are left for %v", keys)
	}
}

// An account's locks don't stay in memory once nobody uses them, also when a
// wait for one was given up.
func TestAccountLocksAreDropped(t *testing.T) {
	s, _ := endpointTestServer(t)
	unlock := s.lockRepoWrite("did:plc:a")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.waitForRepoWrite(ctx, "did:plc:a"); err == nil {
		t.Fatal("locked twice")
	}
	unlock()
	s.lockHandleUpdate("did:plc:a")()
	// Who gave up leaves a goroutine that takes the lock and gives it back.
	for end := time.Now().Add(10 * time.Second); len(s.repoWriteLocks.keys())+len(s.handleUpdateLocks.keys()) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("locks are left for %v and %v", s.repoWriteLocks.keys(), s.handleUpdateLocks.keys())
		}
	}
}
