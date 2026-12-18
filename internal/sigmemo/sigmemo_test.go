package sigmemo

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestKeyOf(t *testing.T) {
	seen := map[Key][]string{}
	for _, parts := range [][]string{
		nil, {""}, {"", ""}, {"a"}, {"a", ""}, {"", "a"}, {"ab"}, {"a", "b"}, {"b", "a"}, {"a", "b", ""},
		{"a\x01\x00\x00\x00\x00\x00\x00\x00b"}, {strings.Repeat("x", 5000)}, {strings.Repeat("x", 4999), "x"},
	} {
		k := KeyOf(parts...)
		if other, ok := seen[k]; ok {
			t.Errorf("%.20q and %.20q have the same key", parts, other)
		}
		if k != KeyOf(parts...) {
			t.Errorf("%.20q has two keys", parts)
		}
		seen[k] = parts
	}
}

func TestSet(t *testing.T) {
	key := func(i int) Key { return KeyOf(fmt.Sprint(i)) }
	s := New(rowBytes) // one row
	if s.Has(key(0)) || s.Has(Key{1}) {
		t.Error("an empty set has something")
	}
	for i := range rowLen {
		s.Add(key(i))
		s.Add(key(i)) // takes no second place
	}
	for i := range rowLen {
		if !s.Has(key(i)) {
			t.Errorf("%d is forgotten", i)
		}
	}
	s.Has(key(0))
	s.Add(key(100))
	for i := range rowLen {
		// 1 was used longest ago.
		if got := s.Has(key(i)); got != (i != 1) {
			t.Errorf("after one more: has %d: %v", i, got)
		}
	}

	for i := range len(Key{}) {
		almost := key(100)
		almost[i] ^= 1
		if s.Has(almost) {
			t.Errorf("has a key that differs in byte %d", i)
		}
	}

	var none *Set
	none.Add(key(1))
	if none.Has(key(1)) {
		t.Error("a nil set remembers")
	}
}

// However many signatures come, the table keeps its size and the latest stay.
func TestSetFlood(t *testing.T) {
	const bytes = 1 << 16
	s := New(bytes)
	key := func(i int) Key { return KeyOf(fmt.Sprint(i)) }
	const n = 10 * bytes / 32
	for i := range n {
		s.Add(key(i))
	}
	if got := s.Len(); got != bytes/32 {
		t.Errorf("Len is %d, want %d", got, bytes/32)
	}
	if got := len(s.rows) * rowBytes; got > bytes {
		t.Errorf("%d bytes, want at most %d", got, bytes)
	}
	held := 0
	for i := range n {
		if s.Has(key(i)) {
			held++
		}
	}
	if held != bytes/32 || !s.Has(key(n-1)) {
		t.Errorf("%d are held, want %d with the last one", held, bytes/32)
	}
}

func TestSetManyAtOnce(t *testing.T) {
	s := New(1 << 20)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 2000 {
				k := KeyOf(fmt.Sprint(g%2, i))
				s.Add(k)
				if !s.Has(k) {
					t.Errorf("%d is forgotten at once", i)
				}
				if s.Has(KeyOf(fmt.Sprint("never added", i))) {
					t.Error("has what was never added")
				}
			}
		})
	}
	wg.Wait()
}

func BenchmarkHas(b *testing.B) {
	s, token := New(8<<20), strings.Repeat("x", 400)
	s.Add(KeyOf("key", token))
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if !s.Has(KeyOf("key", token)) {
				b.Fatal("forgotten")
			}
		}
	})
}
