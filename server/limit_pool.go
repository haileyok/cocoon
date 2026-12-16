package server

import (
	"container/list"
	"sync"
	"time"
)

// rateLimit is a number of events allowed per window.
type rateLimit struct {
	window time.Duration
	limit  int
}

// defaultPoolKeys bounds the keys one limitPool tracks.
const defaultPoolKeys = 100_000

// limitPool counts events per key against up to two rateLimits, in fixed
// windows. A pool serves one limit family and must always be given the same
// limits. The zero value is ready to use.
//
// It is bounded and never fails closed: at maxKeys, a new key evicts the key
// charged least recently. That can reset a stale counter, which these limits
// can afford; refusing every new client while the pool is full can't be.
// Every operation is O(1) amortized: keys are kept in the order they were
// last charged, so expired ones are dropped from the front.
type limitPool struct {
	mu      sync.Mutex
	maxKeys int // 0 means defaultPoolKeys
	entries map[string]*list.Element
	order   list.List // of *poolEntry, least recently charged first
}

type poolEntry struct {
	key    string
	last   time.Time
	starts [2]time.Time
	counts [2]int
}

// allow records one event for key if every limit allows it, and reports
// whether it did. A refused event changes nothing.
func (p *limitPool) allow(limits []rateLimit, key string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entries == nil {
		p.entries = map[string]*list.Element{}
		p.order.Init()
	}
	var longest time.Duration
	for _, lim := range limits {
		longest = max(longest, lim.window)
	}
	// A key not charged for the longest window has no live window left.
	for front := p.order.Front(); front != nil; front = p.order.Front() {
		e := front.Value.(*poolEntry)
		if now.Sub(e.last) < longest {
			break
		}
		p.order.Remove(front)
		delete(p.entries, e.key)
	}

	el := p.entries[key]
	if el != nil {
		e := el.Value.(*poolEntry)
		for i, lim := range limits {
			if now.Sub(e.starts[i]) < lim.window && e.counts[i] >= lim.limit {
				return false
			}
		}
	} else {
		for _, lim := range limits {
			if lim.limit < 1 {
				return false
			}
		}
		maxKeys := p.maxKeys
		if maxKeys <= 0 {
			maxKeys = defaultPoolKeys
		}
		if len(p.entries) >= maxKeys {
			oldest := p.order.Front()
			p.order.Remove(oldest)
			delete(p.entries, oldest.Value.(*poolEntry).key)
		}
		el = p.order.PushBack(&poolEntry{key: key})
		p.entries[key] = el
	}
	e := el.Value.(*poolEntry)
	for i, lim := range limits {
		if now.Sub(e.starts[i]) >= lim.window {
			e.starts[i], e.counts[i] = now, 0
		}
		e.counts[i]++
	}
	if now.After(e.last) {
		e.last = now
	}
	p.order.MoveToBack(el)
	return true
}

// len reports how many keys the pool tracks.
func (p *limitPool) len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}
