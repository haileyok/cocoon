// Package sigmemo remembers signatures that were found to be good, so that a
// token sent with every request is verified once.
//
// Whether a signature fits a key and a message never changes, so an entry can't
// become wrong. Everything that can change is for the caller to check each
// time: which key the issuer has now, when the token expires, and whether it,
// its session or its account was revoked.
package sigmemo

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
)

// A signature is looked for in one row of the table, most recently used first.
// The last one in a full row makes room for a new one.
const (
	rowLen   = 8
	rowBytes = rowLen * sha256.Size
	locks    = 64
)

// Set remembers signatures. A nil Set remembers none.
type Set struct {
	rows [][rowLen]Key
	mu   [locks]struct {
		sync.Mutex
		_ [56]byte // a cache line each
	}
}

// New returns a Set that takes at most this many bytes. The system provides
// them as they are first used.
func New(bytes int) *Set {
	return &Set{rows: make([][rowLen]Key, max(bytes/rowBytes, 1))}
}

// Key stands for a signature, its key and its message. The zero Key is none.
type Key [sha256.Size]byte

// KeyOf hashes everything that a verification depends on. Each part goes with
// its length, so no two lists of parts are the same to it.
func KeyOf(parts ...string) Key {
	var buf [1024]byte
	b := buf[:0]
	for _, p := range parts {
		b = binary.LittleEndian.AppendUint64(b, uint64(len(p)))
		b = append(b, p...)
	}
	return sha256.Sum256(b)
}

// Has reports whether k was added and is still remembered.
func (s *Set) Has(k Key) bool {
	if s == nil {
		return false
	}
	row, mu := s.row(k)
	defer mu.Unlock()
	for i := range row {
		if row[i] == k {
			copy(row[1:i+1], row[:i])
			row[0] = k
			return true
		}
	}
	return false
}

// Add remembers k. Its signature must have been verified, or made here.
func (s *Set) Add(k Key) {
	if s == nil || s.Has(k) {
		return
	}
	row, mu := s.row(k)
	defer mu.Unlock()
	copy(row[1:], row[:])
	row[0] = k
}

// Len counts the signatures remembered, going through the whole table.
func (s *Set) Len() int {
	n := 0
	for i := range s.rows {
		mu := &s.mu[i%locks].Mutex
		mu.Lock()
		for _, k := range s.rows[i] {
			if k != (Key{}) {
				n++
			}
		}
		mu.Unlock()
	}
	return n
}

// row returns k's row, with its lock held.
func (s *Set) row(k Key) (*[rowLen]Key, *sync.Mutex) {
	i := binary.LittleEndian.Uint64(k[:]) % uint64(len(s.rows))
	mu := &s.mu[i%locks].Mutex
	mu.Lock()
	return &s.rows[i], mu
}
