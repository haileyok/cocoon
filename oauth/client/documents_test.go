package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/haileyok/cocoon/oauth/oautherr"
)

// appSites serves clients' metadata, and takes a second for each. broken, if set, is what
// it answers with instead. asked counts the requests, left those whose asker went away.
type appSites struct {
	broken atomic.Pointer[string]
	asked  atomic.Int64
	left   atomic.Int64
}

func (s *appSites) RoundTrip(r *http.Request) (*http.Response, error) {
	s.asked.Add(1)
	select {
	case <-time.After(time.Second):
	case <-r.Context().Done():
		s.left.Add(1)
		return nil, r.Context().Err()
	}
	doc := fmt.Sprintf(`{"client_id":"https://%[1]s/m.json","redirect_uris":["https://%[1]s/cb"],"response_types":["code"],"grant_types":["authorization_code"],"scope":"atproto","dpop_bound_access_tokens":true,"application_type":"web",%s}`, r.URL.Host, asPublic)
	if b := s.broken.Load(); b != nil {
		doc = *b
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(doc))}, nil
}

const anApp = "https://a.apps.dev/m.json"

// Of all who ask for a document at once one fetches it, and one is counted. It doesn't
// matter to the others if that one leaves.
func TestOneFetchForAll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sites := &appSites{}
		m := NewManager(ManagerArgs{Cli: &http.Client{Transport: sites}})
		counted := 0
		allow := func() bool { counted++; return true }
		first, leave := context.WithCancel(WithFetchLimit(t.Context(), allow))
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := m.GetClient(first, anApp); !errors.Is(err, context.Canceled) {
				t.Errorf("the one who left: %v", err)
			}
		})
		synctest.Wait()
		for range 50 {
			wg.Go(func() {
				if c, err := m.GetClient(WithFetchLimit(t.Context(), allow), anApp); err != nil || c.Metadata.ClientID != anApp {
					t.Errorf("one who waited: %v", err)
				}
			})
		}
		synctest.Wait()
		leave()
		wg.Wait()
		if n := sites.asked.Load(); n != 1 || counted != 1 {
			t.Errorf("%d fetches, %d counted, want one", n, counted)
		}
	})
}

// A fetch that nobody waits for any more ends, and says nothing about the client.
func TestAbandonedFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sites := &appSites{}
		m := NewManager(ManagerArgs{Cli: &http.Client{Transport: sites}})
		ctx, leave := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() { _, _ = m.GetClient(ctx, anApp) })
		}
		synctest.Wait()
		leave()
		wg.Wait()
		synctest.Wait()
		if sites.left.Load() != 1 {
			t.Error("the fetch goes on")
		}
		if _, err := m.GetClient(t.Context(), anApp); err != nil {
			t.Errorf("the next one to ask: %v", err)
		}
	})
}

// A client whose document is no good is refused without asking its site each time, and is
// back soon after it is mended.
func TestBrokenClientsAreRemembered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sites := &appSites{}
		m := NewManager(ManagerArgs{Cli: &http.Client{Transport: sites}})
		counted := 0
		ctx := WithFetchLimit(t.Context(), func() bool { counted++; return true })
		broken := "nonsense"
		sites.broken.Store(&broken)
		_, first := m.GetClient(ctx, anApp)
		var oe *oautherr.Error
		if !errors.As(first, &oe) || oe.Code != oautherr.InvalidClientMetadata {
			t.Fatalf("%v", first)
		}
		for range 20 {
			if _, err := m.GetClient(ctx, anApp); err == nil || err.Error() != first.Error() {
				t.Errorf("then: %v, want %v", err, first)
			}
		}
		if n := sites.asked.Load(); n != 1 || counted != 1 {
			t.Errorf("%d fetches, %d counted, want one", n, counted)
		}
		sites.broken.Store(nil)
		time.Sleep(brokenFor)
		if _, err := m.GetClient(ctx, anApp); err != nil {
			t.Errorf("once mended: %v", err)
		}
	})
}

// Over the limit nothing is fetched, but what is known is still found, and the refusal
// isn't taken for a broken client.
func TestFetchLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sites := &appSites{}
		m := NewManager(ManagerArgs{Cli: &http.Client{Transport: sites}})
		if _, err := m.GetClient(t.Context(), anApp); err != nil {
			t.Fatal(err)
		}
		over := WithFetchLimit(t.Context(), func() bool { return false })
		if _, err := m.GetClient(over, anApp); err != nil {
			t.Errorf("a known client: %v", err)
		}
		const other = "https://b.apps.dev/m.json"
		_, err := m.GetClient(over, other)
		var oe *oautherr.Error
		if !errors.Is(err, ErrFetchLimit) || !errors.As(err, &oe) || oe.Status != http.StatusTooManyRequests || oe.RetryAfter == "" {
			t.Errorf("another: %v", err)
		}
		if n := sites.asked.Load(); n != 1 {
			t.Errorf("%d fetches", n)
		}
		if _, err := m.GetClient(t.Context(), other); err != nil {
			t.Errorf("for someone else: %v", err)
		}
	})
}

// Clients in use are kept apart from those that were only asked for, for as long as any
// other: a changed document is seen as soon as before.
func TestClientsInUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sites := &appSites{}
		m := NewManager(ManagerArgs{Cli: &http.Client{Transport: sites}})
		get := func(id string) {
			t.Helper()
			if _, err := m.GetClient(t.Context(), id); err != nil {
				t.Fatal(err)
			}
		}
		get(anApp)
		get("https://b.apps.dev/m.json")
		time.Sleep(metadataFor / 2)
		m.InUse(anApp)
		m.InUse(anApp)
		m.InUse("https://unknown.apps.dev/m.json")
		m.InUse("http://localhost")
		for i := range 2 * cacheLimits.Entries {
			get(fmt.Sprintf("https://n%d.apps.dev/m.json", i))
			if i == cacheLimits.Entries/2 {
				break // each takes a second
			}
		}
		before := sites.asked.Load()
		get(anApp)
		if n := sites.asked.Load(); n != before {
			t.Error("a client in use was fetched again")
		}
		time.Sleep(metadataFor / 2)
		get(anApp)
		if n := sites.asked.Load(); n != before+1 {
			t.Errorf("a client in use is kept for longer than another: %d fetches, before %d", n, before)
		}
	})
}

// Whoever asks while an abandoned fetch is still ending gets one of their own.
func TestAskedAfterAnAbandonedFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newDocuments[string](time.Minute)
		ended := make(chan struct{})
		ctx, leave := context.WithCancel(t.Context())
		go func() {
			_, _ = d.get(ctx, anApp, func(ctx context.Context) (string, error) { <-ended; return "", ctx.Err() })
		}()
		synctest.Wait()
		leave()
		synctest.Wait()
		go func() { time.Sleep(time.Second); close(ended) }()
		v, err := d.get(t.Context(), anApp, func(context.Context) (string, error) { time.Sleep(2 * time.Second); return "a", nil })
		if v != "a" || err != nil {
			t.Errorf("%q, %v", v, err)
		}
		if len(d.fetching) != 0 {
			t.Error("a fetch is left")
		}
	})
}

// Nothing in a client's document ends the server.
func TestPanicInAFetch(t *testing.T) {
	d := newDocuments[string](time.Minute)
	if _, err := d.get(t.Context(), anApp, func(context.Context) (string, error) { panic("a mistake") }); err == nil || !strings.Contains(err.Error(), "a mistake") {
		t.Errorf("%v", err)
	}
	if v, err := d.get(t.Context(), anApp, func(context.Context) (string, error) { return "a", nil }); v != "a" || err != nil {
		t.Errorf("the next one to ask: %q, %v", v, err)
	}
}
