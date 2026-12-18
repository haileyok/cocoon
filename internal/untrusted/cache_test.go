package untrusted

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

var testLimits = Limits{Entries: 500, Bytes: 4 << 20, EntryBytes: 128 << 10}

// What has run out goes on its own, also if nobody asks for anything any more.
func TestCacheRunsOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewCache[string](testLimits)
		has := func(name string) bool { v, ok := c.Get(name); return ok && v == name }
		expect := func(want int) {
			t.Helper()
			synctest.Wait()
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.entries.Len() != want || (c.bytes == 0) != (want == 0) || (c.sweeper == nil) != (want == 0) {
				t.Errorf("%d kept with %d bytes, sweeper %v; want %d", c.entries.Len(), c.bytes, c.sweeper != nil, want)
			}
		}
		for range 2 {
			c.Put("long", "long", 0, time.Hour)
			c.Put("short", "short", 0, time.Minute)
			time.Sleep(59 * time.Second)
			if !has("long") || !has("short") {
				t.Error("something went too early")
			}
			expect(2)
			time.Sleep(62 * time.Second)
			if !has("long") || has("short") {
				t.Error("what ran out is still there")
			}
			expect(1)
			time.Sleep(time.Hour)
			expect(0)
		}

		// Between two sweeps, one that ran out is still there, but not used.
		c.Put("long", "long", 0, time.Hour)
		time.Sleep(30 * time.Second)
		c.Put("short", "short", 0, time.Minute)
		time.Sleep(61 * time.Second)
		expect(2)
		if has("short") {
			t.Error("what ran out is used")
		}
	})
}

// When there is no room, what has run out goes first, then what was used least recently.
func TestCacheMakesRoom(t *testing.T) {
	for _, tt := range []struct {
		name string
		size int
		room int
	}{
		{"entries", 0, testLimits.Entries},
		{"bytes", 100_000, testLimits.Bytes / (100_000 + entryBytes + 8)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := NewCache[int](testLimits)
				add := func(name string, ttl time.Duration) { c.Put(fmt.Sprintf("%-8s", name), 1, tt.size, ttl) }
				has := func(name string) bool { _, ok := c.Get(fmt.Sprintf("%-8s", name)); return ok }
				kept := func() int { n, _ := c.Size(); return n }
				add("used", time.Hour)
				add("unused", time.Hour)
				add("short", time.Second)
				for i := range tt.room - 3 {
					add(fmt.Sprint(i), time.Hour)
				}
				if !has("used") || !has("short") || kept() != tt.room {
					t.Fatalf("%d of %d are kept", kept(), tt.room)
				}
				time.Sleep(2 * time.Second)
				add("new", time.Hour)
				if kept() != tt.room || !has("used") || has("short") {
					t.Errorf("%d kept, want the one that ran out to go", kept())
				}
				add("newer", time.Hour)
				if kept() != tt.room || has("unused") || !has("used") || !has("0") || !has("new") || !has("newer") {
					t.Errorf("%d kept, want the least recently used to go", kept())
				}
				// The same names again take no more.
				_, before := c.Size()
				for range 3 {
					add("new", time.Hour)
				}
				if n, bytes := c.Size(); n != tt.room || bytes != before || bytes > testLimits.Bytes {
					t.Errorf("%d kept with %d bytes, before %d", n, bytes, before)
				}
				// One that is too large replaces what there was, and costs the others nothing.
				c.Put("new     ", 2, testLimits.EntryBytes, time.Hour)
				if has("new") || !has("used") || kept() != tt.room-1 {
					t.Errorf("%d kept after one that is too large", kept())
				}
				c.Remove("used    ")
				if n, bytes := c.Size(); has("used") || n != tt.room-2 || bytes >= before {
					t.Errorf("%d kept with %d bytes after one was removed", n, bytes)
				}
			})
		})
	}
}

// A name doesn't keep the text that it is a part of.
func TestCacheKeepsOnlyNames(t *testing.T) {
	c := NewCache[int](testLimits)
	heap := func() int {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int(m.HeapAlloc)
	}
	before := heap()
	for i := range 200 {
		request := fmt.Sprintf("n%d %0100000d", i, 0)
		c.Put(request[:strings.IndexByte(request, ' ')], i, 0, time.Hour)
	}
	if each := (heap() - before) / 200; each > 5000 {
		t.Errorf("%d bytes are kept for each", each)
	}
	runtime.KeepAlive(c)
}
