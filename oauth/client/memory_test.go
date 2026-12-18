package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/haileyok/cocoon/internal/untrusted/untrustedtest"
	"github.com/haileyok/cocoon/oauth/oautherr"
)

// clientSites is a manager for clients whose metadata has the members of metadata, and
// whose jwks_uri has jwks. asked counts the documents that were fetched.
func clientSites(metadata, jwks string) (m *Manager, asked *int) {
	asked = new(int)
	return NewManager(ManagerArgs{Cli: &http.Client{Transport: handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*asked++
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/jwks" {
			fmt.Fprint(w, jwks)
			return
		}
		fmt.Fprintf(w, `{"client_id":"https://%[1]s/m.json","redirect_uris":["https://%[1]s/cb"],"response_types":["code"],"grant_types":["authorization_code"],"scope":"atproto","dpop_bound_access_tokens":true,"application_type":"web",%[2]s}`,
			r.Host, strings.ReplaceAll(metadata, "HOST", r.Host))
	})}}}), asked
}

const (
	asPublic  = `"token_endpoint_auth_method":"none"`
	asPrivate = `"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"ES256"`
	ownKeys   = asPrivate + `,"jwks_uri":"https://HOST/jwks"`
)

// ecKey is a key with more members, and list is as many items as there are in n bytes.
func ecKey(more string) string {
	return `{"kty":"EC","crv":"P-256","kid":"a","x":"a","y":"a"` + more + `}`
}
func list(item string, n int) string {
	return "[" + strings.Repeat(item+",", n/(len(item)+1)) + item + "]"
}

func heapInUse() int {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int(m.HeapAlloc)
}

// What clients publish can be of any kind, and little of it stays in memory.
func TestClientsKeepLittleMemory(t *testing.T) {
	const large, small = 480_000, 20_000
	for _, tt := range []struct {
		name           string
		n              int
		metadata, jwks string
	}{
		{"many keys", 8, asPrivate + `,"jwks":{"keys":` + list(ecKey(""), large) + `}`, ""},
		{"a key with many members", 3, asPrivate + `,"jwks":{"keys":[` + ecKey(`,"z":`+list("{}", large)) + `]}`, ""},
		{"a published key with many members", 3, ownKeys, `{"keys":[` + ecKey(`,"z":`+list("{}", large)) + `]}`},
		{"many that are not so large", 200, asPrivate + `,"jwks":{"keys":[` + ecKey(`,"z":`+list(`"a"`, small)) + `]}`, ""},
		{"many that are just small enough", 300, asPublic + `,"client_name":"` + strings.Repeat("a", 120_000) + `"`, ""},
	} {
		m, _ := clientSites(tt.metadata, tt.jwks)
		before := heapInUse()
		for i := range tt.n {
			c, err := m.GetClient(t.Context(), fmt.Sprintf("https://n%d.apps.dev/m.json", i))
			if err != nil || tt.metadata[:len(asPrivate)] == asPrivate && len(c.Keys) == 0 {
				t.Fatalf("%s: %.300v", tt.name, err)
			}
		}
		if kept := heapInUse() - before; kept > 20<<20 {
			t.Errorf("%s: %d MB are kept", tt.name, kept>>20)
		}
		runtime.KeepAlive(m)
	}
}

// A client from the cache is the same as the one that was fetched. An ordinary one is
// fetched once, one with more than any real one has each time.
func TestClientsFromTheCache(t *testing.T) {
	certificates := `,"alg":"ES256","use":"sig","key_ops":["verify"],"x5c":` + list(`"`+strings.Repeat("a", 2000)+`"`, 6000)
	for _, tt := range []struct {
		name           string
		metadata, jwks string
		asked          int
	}{
		{"public", asPublic + `,"client_name":"A","logo_uri":"https://HOST/a.png"`, "", 1},
		{"keys", asPrivate + `,"jwks":{"keys":[` + ecKey("") + `,` + ecKey(certificates) + `]}`, "", 1},
		{"published keys", ownKeys, `{"keys":[` + ecKey("") + `,` + ecKey(certificates) + `]}`, 2},
		{"large", asPublic + `,"client_name":"` + strings.Repeat("a", 200_000) + `"`, "", 2},
	} {
		m, asked := clientSites(tt.metadata, tt.jwks)
		first, err := m.GetClient(t.Context(), "https://a.apps.dev/m.json")
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		again, err := m.GetClient(t.Context(), "https://a.apps.dev/m.json")
		if err != nil || !reflect.DeepEqual(first, again) {
			t.Errorf("%s: %.500v, want %.500v, %v", tt.name, again, first, err)
		}
		if *asked != tt.asked {
			t.Errorf("%s: %d documents were fetched, want %d", tt.name, *asked, tt.asked)
		}
	}
}

// Large documents are read a few at a time. Ordinary ones don't wait for those.
func TestLargeClientsWaitForAPlace(t *testing.T) {
	untrustedtest.TakePlaces(t)
	for _, tt := range []struct {
		name           string
		metadata, jwks string
		waits          bool
	}{
		{"ordinary metadata", asPublic, "", false},
		{"ordinary keys", ownKeys, `{"keys":[` + ecKey("") + `]}`, false},
		{"large metadata", asPublic + `,"x":` + list("{}", 100_000), "", true},
		{"large keys", ownKeys, `{"keys":[` + ecKey(`,"z":`+list("{}", 100_000)) + `]}`, true},
	} {
		m, _ := clientSites(tt.metadata, tt.jwks)
		get := func(ctx context.Context) error {
			_, err := m.GetClient(ctx, "https://a.apps.dev/m.json")
			return err
		}
		if tt.waits {
			untrustedtest.NeedsPlace(t, tt.name, get)
		} else if err := get(t.Context()); err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

// Nobody is told all that is wrong with a document that has nothing right.
func TestClientErrorsAreShort(t *testing.T) {
	long := strings.Repeat("a", 400_000)
	for _, tt := range []struct{ metadata, code, want string }{
		{asPublic + `,"contacts":` + list("1", 400_000), oautherr.InvalidClientMetadata, `Unable to obtain client metadata for "https://a.apps.dev/m.json": Validation of "contacts.0" failed with error: Expected string, received number Validation of "contacts.1" failed`},
		{asPublic + `,"redirect_uris":["https://user:pw@HOST/` + long + `"]`, oautherr.InvalidRedirectURI, "Redirect URI https://user:pw@a.apps.dev/aaa"},
		{asPublic + `,"scope":"atproto ` + long[:200_000] + " " + long[:200_000] + `"`, oautherr.InvalidClientMetadata, `Duplicate scope "aaa`},
	} {
		m, _ := clientSites(tt.metadata, "")
		_, err := m.GetClient(t.Context(), "https://a.apps.dev/m.json")
		var oe *oautherr.Error
		if !errors.As(err, &oe) || oe.Code != tt.code || !strings.HasPrefix(oe.Description, tt.want) || len(oe.Description) > 5000 || len(err.Error()) > 10_000 {
			text := fmt.Sprint(err)
			t.Errorf("%d bytes: %.500s", len(text), text)
		}
	}
	// The reference stops at a URL that can't be parsed, also at one after many mistakes.
	m, _ := clientSites(asPublic+`,"redirect_uris":[`+strings.Repeat("1,", 10_000)+`"https://["]`, "")
	if _, err := m.GetClient(t.Context(), "https://a.apps.dev/m.json"); err == nil || !strings.HasSuffix(err.Error(), ": Invalid URL") {
		t.Errorf("got %.500v", err)
	}
	if s := shortText("a" + strings.Repeat("é", 3000)); !utf8.ValidString(s) || len(s) < maxErrorText || len(s) > maxErrorText+3 {
		t.Errorf("cut to %d bytes, ending in %q", len(s), s[len(s)-6:])
	}
	// Their text isn't even made.
	if n := len(schemaError(make([]issue, 100_000)).Error()); n > 5000 {
		t.Errorf("%d bytes for 100,000 mistakes", n)
	}
	// And all that is wrong with an ordinary one is said.
	m, _ = clientSites(asPublic+`,"contacts":`+list("1", 60), "")
	if _, err := m.GetClient(t.Context(), "https://a.apps.dev/m.json"); err == nil || strings.Count(err.Error(), "Expected string, received number") < 30 || strings.Contains(err.Error(), "...") {
		t.Errorf("got %.5000v", err)
	}
}
