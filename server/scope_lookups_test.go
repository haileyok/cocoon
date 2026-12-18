package server

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/haileyok/cocoon/internal/lexschema"
	"github.com/haileyok/cocoon/oauth/scopes"
)

// largeSets finds every permission set, each with many space types of its own.
type largeSets struct {
	types  int
	takes  time.Duration
	asked  int
	inUse  func()
	broken string
}

func (r *largeSets) wait(ctx context.Context) error {
	r.asked++
	if r.takes == 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(r.takes):
		return nil
	}
}

func (r *largeSets) ResolvePermissionSet(ctx context.Context, _ string) (*lexschema.SchemaPermissionSet, error) {
	return &lexschema.SchemaPermissionSet{}, r.wait(ctx)
}

func (r *largeSets) ResolveSpacePermissions(_ context.Context, nsid string) ([]*scopes.SpacePermission, error) {
	if r.inUse != nil {
		r.inUse()
	}
	out := make([]*scopes.SpacePermission, r.types)
	for i := range out {
		out[i] = &scopes.SpacePermission{Type: fmt.Sprintf("%s%d", nsid, i)}
	}
	return out, nil
}

func (r *largeSets) ResolveSpaceCollections(ctx context.Context, nsid string) ([]string, error) {
	if nsid == r.broken {
		return nil, fmt.Errorf("broken")
	}
	return nil, r.wait(ctx)
}

func includes(n int) string {
	list := make([]string, n)
	for i := range list {
		list[i] = fmt.Sprintf("include:com.example.set%d", i)
	}
	return strings.Join(append(list, "space:com.example.direct", "atproto"), " ")
}

// All lookups of a request together have a time to end by, however many there are.
func TestScopeLookupsHaveAnEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		r := &largeSets{types: 10, takes: time.Second}
		s := &Server{scopeResolver: r}
		err := s.validateRequestedScopes(t.Context(), includes(100))
		if took := time.Since(start); err == nil || took != scopeLookupTime {
			t.Errorf("%v after %s and %d lookups", err, took, r.asked)
		}
		// Those of an ordinary request, even from slow servers, fit in.
		start = time.Now()
		r.asked = 0
		if err := s.validateRequestedScopes(t.Context(), includes(3)); err != nil || r.asked != 34 {
			t.Errorf("%v after %s and %d lookups", err, time.Since(start), r.asked)
		}
	})
}

// It doesn't collect the space types of all its sets either.
func TestScopeLookupsForgetEachSet(t *testing.T) {
	most, before := 0, 0
	r := &largeSets{types: 5000, inUse: func() {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		if before == 0 {
			before = int(m.HeapAlloc)
		}
		most = max(most, int(m.HeapAlloc)-before)
	}}
	s := &Server{scopeResolver: r}
	if err := s.validateRequestedScopes(t.Context(), includes(60)); err != nil {
		t.Fatalf("%v after %d lookups", err, r.asked)
	}
	if most > 5<<20 {
		t.Errorf("%d MB are in use at the end", most>>20)
	}
	// Each of the types still has to be there.
	r.inUse, r.broken = nil, "com.example.set594999"
	if err := s.validateRequestedScopes(t.Context(), includes(60)); err == nil || !strings.Contains(err.Error(), r.broken) {
		t.Errorf("got %v", err)
	}
	r.broken = "com.example.direct"
	if err := s.validateRequestedScopes(t.Context(), includes(1)); err == nil || !strings.Contains(err.Error(), r.broken) {
		t.Errorf("got %v", err)
	}
}
