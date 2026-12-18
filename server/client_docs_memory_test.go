package server

import (
	"context"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/untrusted/untrustedtest"
)

// What apps publish for their attestations is kept as it came, and little of it.
func TestAttestingClientsKeepLittleMemory(t *testing.T) {
	key := func(more string) string {
		return `{"kty":"EC","crv":"P-256","kid":"a","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"` + more + `}`
	}
	members := func(n int) string { return `,"z":[{}` + strings.Repeat(",{}", n) + `]` }
	metadata := func(keys string) string { return `{"redirect_uris":["https://a.dev/cb"],"jwks":` + keys + `}` }
	for _, tt := range []struct {
		name  string
		keys  string
		n     int
		asked int // for the same one twice
	}{
		{"ordinary", `{"keys":[` + key("") + `]}`, 1, 1},
		{"large", `{"keys":[` + key(members(150_000)) + `]}`, 5, 2},
		{"not so large", `{"keys":[` + key(members(5_000)) + `]}`, 200, 1},
	} {
		var clients attestationClients
		clients.init()
		asked := 0
		get := func(ctx context.Context, name string) (*attestingClient, []attestationKey, error) {
			fetch := func(doc string) func(context.Context, string) ([]byte, error) {
				return func(context.Context, string) ([]byte, error) { asked++; return []byte(doc), nil }
			}
			c, err := cachedClientDocument(ctx, fetch(metadata(tt.keys)), clients.metadata, name, parseAttestingClient)
			if err != nil {
				return nil, nil, err
			}
			keys, err := cachedClientDocument(ctx, fetch(tt.keys), clients.jwks, name, parseAttestationKeys)
			return c, keys, err
		}
		heap := func() int {
			runtime.GC()
			runtime.GC()
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			return int(m.HeapAlloc)
		}
		before := heap()
		for i := range tt.n {
			c, keys, err := get(t.Context(), fmt.Sprint(i))
			if err != nil || len(keys) != 1 || len(c.keys) != 1 {
				t.Fatalf("%s: %d keys, %v", tt.name, len(keys), err)
			}
			if i > 0 {
				continue
			}
			c2, keys2, err := get(t.Context(), fmt.Sprint(i))
			if err != nil || !reflect.DeepEqual(c, c2) || !reflect.DeepEqual(keys, keys2) {
				t.Errorf("%s: another the second time, %v", tt.name, err)
			}
			if asked != 2*tt.asked {
				t.Errorf("%s: %d documents were fetched, want %d", tt.name, asked, 2*tt.asked)
			}
		}
		if kept := heap() - before; kept > 20<<20 {
			t.Errorf("%s: %d MB are kept", tt.name, kept>>20)
		}
		runtime.KeepAlive(&clients)
	}

	var clients attestationClients
	clients.init()
	untrustedtest.TakePlaces(t)
	large := []byte(metadata(`{"keys":[` + key(members(100_000)) + `]}`))
	untrustedtest.NeedsPlace(t, "a large document", func(ctx context.Context) error {
		_, err := cachedClientDocument(ctx, func(context.Context, string) ([]byte, error) { return large, nil }, clients.metadata, "a", parseAttestingClient)
		return err
	})
}
