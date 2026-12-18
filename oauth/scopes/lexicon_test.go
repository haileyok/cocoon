package scopes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Callers who need the same name at once share one lookup. It goes on while one of them
// is there, whoever began it.
func TestLookupsAreShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLookupCache()
		var asked, stopped int
		finish := make(chan struct{})
		find := func(ctx context.Context) (string, error) {
			asked++
			select {
			case <-finish:
				return "found", nil
			case <-ctx.Done():
				stopped++
				return "", ctx.Err()
			}
		}
		type caller struct {
			leave context.CancelFunc
			got   string
			err   error
		}
		come := func(name string) *caller {
			ctx, leave := context.WithCancel(t.Context())
			cl := &caller{leave: leave, err: errors.New("still waiting")}
			go func() { cl.got, cl.err = lookup(ctx, c, name, time.Hour, time.Hour, find) }()
			synctest.Wait()
			return cl
		}
		first, second, other := come("a"), come("a"), come("b")
		if asked != 2 {
			t.Fatalf("asked %d times for two names", asked)
		}
		first.leave()
		other.leave()
		synctest.Wait()
		if !errors.Is(first.err, context.Canceled) || !errors.Is(other.err, context.Canceled) || stopped != 1 {
			t.Errorf("who left got %v and %v, %d lookups stopped, want the one that nobody needs", first.err, other.err, stopped)
		}
		third := come("a")
		again := come("b") // the one before says nothing about the name
		close(finish)
		synctest.Wait()
		for name, cl := range map[string]*caller{"second": second, "third": third, "again": again, "later": come("a")} {
			if cl.got != "found" || cl.err != nil {
				t.Errorf("%s: got %q, %v", name, cl.got, cl.err)
			}
		}
		if asked != 3 || len(c.running) != 0 {
			t.Errorf("asked %d times, want 3; %d are running", asked, len(c.running))
		}
	})
}

// A lookup that panics is a failure, for all who wait for it.
func TestLookupsThatPanic(t *testing.T) {
	c := newLookupCache()
	for range 2 {
		got, err := lookup(t.Context(), c, "a", time.Hour, time.Hour, func(context.Context) (int, error) { panic("no") })
		if got != 0 || err == nil || !strings.HasPrefix(err.Error(), "panic: no\n") || len(err.Error()) > maxErrorText+3 {
			t.Errorf("got %d, %v", got, err)
		}
	}
}

// memoryStore is a LexiconStore.
type memoryStore struct {
	mu   sync.Mutex
	docs map[string]string
	used []string // the names and why
	kept []string // the accounts and names
}

func (m *memoryStore) Has(ctx context.Context, nsid string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return ctx.Err() == nil && m.docs[nsid] != ""
}

func (m *memoryStore) Last(_ context.Context, nsid string, err error) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.docs[nsid] != "" {
		m.used = append(m.used, fmt.Sprintf("%s: %v", nsid, err))
	}
	return m.docs[nsid]
}

func (m *memoryStore) Replace(ctx context.Context, nsid, doc string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() == nil && m.docs[nsid] != "" {
		m.docs[nsid] = doc
	}
}

func (m *memoryStore) Keep(_ context.Context, did, nsid, doc string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kept = append(m.kept, did+" "+nsid)
	m.docs[nsid] = doc
}

// spacePerm is a permission for a space type under com.example.
func spacePerm(typ string) map[string]any {
	return map[string]any{"type": "permission", "resource": "space", "spaceType": "com.example." + typ}
}

// While a lexicon can't be had, the last good one is used that a token was issued with.
func TestLastGoodLexicon(t *testing.T) {
	const name = "com.example.name"
	store := &memoryStore{docs: map[string]string{}}
	// restart is a resolver that remembers nothing.
	restart := func(answer func(string) map[string]any) *LexiconResolver {
		r, _ := lookupTestResolver(t, answer, refusal(t, "RecordNotFound", "gone"))
		r.SetStore(store)
		return r
	}
	want := func(when string, r *LexiconResolver, kind string, n int, ok bool) {
		t.Helper()
		if got, err := lookups[kind](r, t.Context(), name); got != n || (err == nil) != ok {
			t.Errorf("%s: %s: got %d, %v; want %d, %t", when, kind, got, err, n, ok)
		}
	}
	twoSpaces := func(string) map[string]any { return setOf(spacePerm("a"), spacePerm("b")) }

	r := restart(refuseAll)
	want("never seen", r, "set", 0, false)
	r.Keep(t.Context(), "did:a", []string{name}) // a failure
	r = restart(twoSpaces)
	want("published", r, "set", 2, true)
	r = restart(refuseAll)
	want("without a token", r, "set", 0, false)
	r = restart(twoSpaces)
	want("published", r, "set", 2, true)
	r.Keep(t.Context(), "did:a", []string{"com.example.unknown", name})
	if len(store.kept) != 1 || store.kept[0] != "did:a "+name || len(store.used) != 0 {
		t.Errorf("kept %q, used %q", store.kept, store.used)
	}
	r = restart(refuseAll)
	want("deleted", r, "set", 2, true)
	want("deleted", r, "set's spaces", 2, true)
	want("deleted", r, "space", 0, false) // it is a set
	if len(store.used) != 1 || !strings.Contains(store.used[0], name+": ") || !strings.Contains(store.used[0], "RecordNotFound: gone") {
		t.Errorf("used %q, want it looked up once", store.used)
	}
	// Those that follow replace it without a token.
	r = restart(func(string) map[string]any { return setOf(spacePerm("c")) })
	want("smaller", r, "set's spaces", 1, true)
	r = restart(refuseAll)
	want("smaller, then deleted", r, "set's spaces", 1, true)
	// Not one that isn't valid.
	r = restart(func(string) map[string]any {
		doc := spaceWith("com.example.record")
		doc["defs"].(map[string]any)["main"].(map[string]any)["key"] = "none"
		return doc
	})
	want("invalid", r, "set", 1, true)
	r = restart(func(string) map[string]any { return setOf("no permission") })
	want("invalid", r, "set", 1, true)
	r = restart(func(string) map[string]any {
		return map[string]any{"defs": map[string]any{"main": map[string]any{"type": "none"}}}
	})
	want("invalid", r, "set", 1, true)
	r = restart(func(string) map[string]any { return spaceWith("com.example.record") })
	want("a space", r, "set", 0, false)
	want("a space", r, "space", 1, true)
	r.Keep(t.Context(), "did:b", []string{name})
	if len(store.kept) != 2 || store.kept[1] != "did:b "+name {
		t.Errorf("kept %q", store.kept)
	}
	r = restart(refuseAll)
	want("a space, then deleted", r, "set", 0, false)
	want("a space, then deleted", r, "space", 1, true)
	r = restart(func(string) map[string]any {
		return map[string]any{"defs": map[string]any{"main": map[string]any{"type": "token"}}}
	})
	want("something else", r, "space", 0, false)
	want("something else", r, "set", 0, false)
	want("something else", r, "set's spaces", 0, false)
	r.Keep(t.Context(), "did:a", []string{name}) // it says nothing about scopes
	if len(store.kept) != 2 {
		t.Errorf("kept %q", store.kept)
	}
	r = restart(refuseAll)
	want("something else, then deleted", r, "set", 0, false)
	want("something else, then deleted", r, "space", 0, false)
	r = restart(func(string) map[string]any { return map[string]any{"defs": map[string]any{}} })
	want("nothing", r, "set", 0, false)
	// One that can't be read any more is none.
	store.docs[name] = "{"
	r = restart(refuseAll)
	want("unreadable", r, "set", 0, false)
}

// A changed lexicon is used after five minutes, and after five minutes a server that
// didn't answer is asked again.
func TestLexiconsRunOut(t *testing.T) {
	r := NewLexiconResolver()
	if r.posTTL != 5*time.Minute || r.lastAfter != 10*time.Second {
		t.Errorf("%s, %s", r.posTTL, r.lastAfter)
	}
	ok := true
	spaces := []any{spacePerm("a")}
	r, asked := lookupTestResolver(t, func(string) map[string]any {
		if ok {
			return setOf(spaces...)
		}
		return nil
	}, "{}")
	r.SetStore(&memoryStore{docs: map[string]string{}})
	r.negTTL = time.Hour
	want := func(when string, n, times int) {
		t.Helper()
		got, err := lookups["set"](r, t.Context(), "com.example.set")
		if got != n || err != nil || *asked != times {
			t.Errorf("%s: got %d, %v, asked %d times; want %d, %d times", when, got, err, *asked, n, times)
		}
	}
	runOut := func() { r.cache = newLookupCache() }
	want("first", 1, 1)
	r.Keep(t.Context(), "did:a", []string{"com.example.set"})
	want("again", 1, 1)
	ok = false
	runOut()
	r.posTTL = 50 * time.Millisecond
	want("no answer", 1, 2)
	r.posTTL = time.Hour
	ok = true
	spaces = append(spaces, spacePerm("b"))
	time.Sleep(60 * time.Millisecond)
	want("back", 2, 3)
	ok = false
	runOut()
	want("no answer once more", 2, 4)
	want("no answer, again", 2, 4)
}

// A server that doesn't answer holds up who needs its lexicon only for a short time if
// there is a last good one, and otherwise for as long as before.
func TestLastGoodLexiconAfterAWhile(t *testing.T) {
	store := &memoryStore{docs: map[string]string{}}
	r, _ := lookupTestResolver(t, func(string) map[string]any { return setOf(spacePerm("a")) }, "")
	r.SetStore(store)
	if _, err := r.ResolvePermissionSet(t.Context(), "com.example.known"); err != nil {
		t.Fatal(err)
	}
	r.Keep(t.Context(), "did:a", []string{"com.example.known"})

	r, _ = lookupTestResolver(t, refuseAll, "")
	r.SetStore(store)
	r.lastAfter = 50 * time.Millisecond
	var left atomic.Int32
	r.httpClient = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		left.Add(1)
		return nil, req.Context().Err()
	})}
	start := time.Now()
	ps, err := r.ResolvePermissionSet(t.Context(), "com.example.known")
	if err != nil || len(ps.Permissions) != 1 || time.Since(start) > 5*time.Second || left.Load() != 1 {
		t.Errorf("got %v, %v after %s, %d requests stopped", ps, err, time.Since(start), left.Load())
	}
	if len(store.used) != 1 || !strings.Contains(store.used[0], "took more than 50ms") {
		t.Errorf("used %q", store.used)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if _, err := r.ResolvePermissionSet(ctx, "com.example.unknown"); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() == nil {
		t.Errorf("got %v, before the caller left: %t", err, ctx.Err() == nil)
	}
}
