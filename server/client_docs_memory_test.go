package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/haileyok/cocoon/internal/logging"
	"github.com/haileyok/cocoon/internal/untrusted/untrustedtest"
	"github.com/haileyok/cocoon/oauth/provider"
)

// A client whose document has nothing right gets a short answer, and the log a short line.
func TestRefusedClientsAreShort(t *testing.T) {
	s := newTestServer(t)
	var log bytes.Buffer
	s.logger = logging.New(&log, slog.LevelInfo)
	attachOauthProviderWith(t, s, func(a *provider.Args) {
		a.ClientManagerArgs.Cli = &http.Client{Transport: handleUpdateRoundTripper(func(r *http.Request) (*http.Response, error) {
			doc := `{"client_id":"` + r.URL.String() + `","contacts":[1` + strings.Repeat(",1", 200_000) + `]}`
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(doc))}, nil
		})}
	})
	const redirect = "http://127.0.0.1/"
	form, _ := url.ParseQuery(parForm(redirect))
	form.Set("client_id", "https://a.apps.dev/m.json")
	rec := pushPar(t, s, form, newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil))
	if rec.Code != 400 || decodeOauthError(t, rec) != "invalid_client_metadata" || !strings.Contains(rec.Body.String(), `Validation of \"contacts.0\" failed with error: Expected string, received number`) || rec.Body.Len() > 10_000 {
		t.Errorf("%d, %d bytes: %.300s", rec.Code, rec.Body.Len(), rec.Body)
	}
	if log.Len() == 0 || log.Len() > 20_000 {
		t.Errorf("%d bytes were logged: %.300s", log.Len(), log.String())
	}
}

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

// The answer names the address of an app's keys, which can be nearly as long as the app's
// document.
func TestRefusedAttestationsAreShort(t *testing.T) {
	a := newAttestNet(t)
	long := "https://keys.example.com/" + strings.Repeat("é", 100_000)
	clientID, _ := attestRoutesApp(t, func(base string) map[string]any {
		return map[string]any{"/client-metadata.json": attestClientMetadata(base+"/client-metadata.json", map[string]any{"jwks_uri": long})}
	})
	r := a.attestExchange(t, a.attestSpace(t, clientID), a.app.attest(t, a.hostAud(), attestOpts{iss: clientID}))
	attestRejected(t, r, `Could not resolve client JWKS from "https://keys.example.com/éé`)
	if len(r.raw) > 10_000 || !utf8.ValidString(r.message()) {
		t.Errorf("%d bytes: %.300s", len(r.raw), r.raw)
	}
}

// One that can't be read is fetched again the next time, so that its author can put it
// right, and one that can be read after an hour.
func TestAttestingClientsAreFetchedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var clients attestationClients
		clients.init()
		doc, asked := `{"redirect_uris":[]}`, 0
		get := func() error {
			_, err := cachedClientDocument(t.Context(), func(context.Context, string) ([]byte, error) { asked++; return []byte(doc), nil }, clients.metadata, "a", parseAttestingClient)
			return err
		}
		expect := func(when string, bad bool, want int) {
			t.Helper()
			if err := get(); (err != nil) != bad || asked != want {
				t.Errorf("%s: %v, fetched %d times, want %d", when, err, asked, want)
			}
		}
		expect("a bad one", true, 1)
		expect("a bad one again", true, 2)
		doc = `{"redirect_uris":["https://a.dev/cb"]}`
		expect("put right", false, 3)
		time.Sleep(59 * time.Minute)
		expect("within the hour", false, 3)
		time.Sleep(2 * time.Minute)
		expect("after it", false, 4)
		time.Sleep(2 * time.Hour) // until nothing is kept
	})
}
