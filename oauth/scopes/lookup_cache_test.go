package scopes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/lexschema"
	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/haileyok/cocoon/internal/untrusted/untrustedtest"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const lookupTestDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

// lookupTestResolver finds the authority of every name, and gets every lexicon from
// answer. If answer returns nil, the authority's server refuses with refusal instead.
// The count is of the lexicons it asked for. A lookup whose caller has left can still ask
// for a moment, beside the next one.
func lookupTestResolver(t *testing.T, answer func(nsid string) map[string]any, refusal string) (*LexiconResolver, *atomic.Int32) {
	t.Helper()
	asked := new(atomic.Int32)
	r := NewLexiconResolverWithDirectory(mockDirectory{lookupTestDID: &identity.AtprotoIdentity{DID: lookupTestDID,
		Services: map[string]identity.ServiceEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: "https://pds.example.com"}}}})
	dns := lexiconTestDNS(t, lookupTestDID)
	r.dns.Resolver = net.Resolver{PreferGo: true, Dial: dns.Dial}
	r.SetLocalLexiconReader(func(ctx context.Context, _ atmos.DID, nsid atmos.NSID) ([]byte, bool, error) {
		asked.Add(1)
		doc := answer(nsid.String())
		if doc == nil {
			return nil, false, ctx.Err()
		}
		doc["$type"], doc["lexicon"], doc["id"] = "com.atproto.lexicon.schema", int64(1), nsid.String()
		raw, err := cbor.Marshal(doc)
		if err != nil {
			t.Error(err)
		}
		return raw, true, nil
	})
	r.httpClient = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(refusal))}, nil
	})}
	return r, asked
}

func refuseAll(string) map[string]any { return nil }

func refusal(t *testing.T, name, message string) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"error": name, "message": message})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// setOf is a permission set with permissions.
func setOf(permissions ...any) map[string]any {
	return map[string]any{"defs": map[string]any{"main": map[string]any{"type": "permission-set", "permissions": permissions}}}
}

func spaceWith(collections ...any) map[string]any {
	return map[string]any{"defs": map[string]any{"main": map[string]any{"type": "space", "key": "any", "collections": collections}}}
}

// lookups are the three things a resolver looks up by a name.
var lookups = map[string]func(r *LexiconResolver, ctx context.Context, nsid string) (int, error){
	"set": func(r *LexiconResolver, ctx context.Context, nsid string) (int, error) {
		ps, err := r.ResolvePermissionSet(ctx, nsid)
		if ps == nil {
			return 0, err
		}
		return len(ps.Permissions), err
	},
	"set's spaces": func(r *LexiconResolver, ctx context.Context, nsid string) (int, error) {
		perms, err := r.ResolveSpacePermissions(ctx, nsid)
		return len(perms), err
	},
	"space": func(r *LexiconResolver, ctx context.Context, nsid string) (int, error) {
		cols, err := r.ResolveSpaceCollections(ctx, nsid)
		return len(cols), err
	},
}

func heapInUse() int {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int(m.HeapAlloc)
}

// The resolver keeps a limited amount of memory, whatever other servers answer.
func TestLookupsKeepLittleMemory(t *testing.T) {
	const most = 25 << 20
	repeat := func(n int, item any) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = item
		}
		return out
	}
	long := strings.Repeat("a", 900_000)
	for _, tt := range []struct {
		name   string
		lookup string
		n      int
		answer func(nsid string) map[string]any
		errors bool
	}{
		{"long refusals of sets", "set", 25, refuseAll, true},
		{"long refusals of sets' spaces", "set's spaces", 25, refuseAll, true},
		{"long refusals of spaces", "space", 25, refuseAll, true},
		{"errors that quote the lexicon", "space", 40, func(string) map[string]any {
			doc := spaceWith()
			doc["defs"].(map[string]any)["main"].(map[string]any)["key"] = long
			return doc
		}, true},
		{"sets with long texts", "set", 40, func(string) map[string]any {
			doc := setOf()
			doc["defs"].(map[string]any)["main"].(map[string]any)["title"] = long
			return doc
		}, false},
		{"sets with many small permissions", "set", 10, func(string) map[string]any {
			return setOf(repeat(20_000, map[string]any{"type": "permission", "resource": "x"})...)
		}, false},
		{"sets just below the limit for one", "set", 400, func(string) map[string]any {
			return setOf(map[string]any{"type": "permission", "resource": long[:100_000]})
		}, false},
		{"sets with many spaces", "set's spaces", 25, func(string) map[string]any {
			return setOf(repeat(10_000, map[string]any{"type": "permission", "resource": "space", "spaceType": "com.example.space"})...)
		}, false},
		{"spaces with many collections", "space", 40, func(string) map[string]any {
			return spaceWith(repeat(30_000, "com.example.record")...)
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := lookupTestResolver(t, tt.answer, refusal(t, "X", strings.Repeat("a", 1_900_000)))
			before := heapInUse()
			for i := range tt.n {
				if _, err := lookups[tt.lookup](r, t.Context(), fmt.Sprintf("com.example.n%d", i)); (err != nil) != tt.errors {
					t.Fatalf("%.300v", err)
				}
			}
			if kept := heapInUse() - before; kept > most {
				t.Errorf("%d MB are kept", kept>>20)
			}
			runtime.KeepAlive(r)
		})
	}
}

// A name comes from a request, and must not keep the rest of the request.
func TestLookupsKeepNoRequest(t *testing.T) {
	r, _ := lookupTestResolver(t, func(string) map[string]any { return setOf() }, "")
	before := heapInUse()
	for i := range 500 {
		request := fmt.Sprintf("com.example.n%d %0100000d", i, 0)
		if _, err := r.ResolvePermissionSet(t.Context(), request[:strings.IndexByte(request, ' ')]); err != nil {
			t.Fatal(err)
		}
	}
	if each := (heapInUse() - before) / 500; each > 10_000 {
		t.Errorf("%d bytes are kept for each", each)
	}
	runtime.KeepAlive(r)
}

// Neither the caller nor the log gets more than the beginning of another server's words,
// and it ends with a whole character.
func TestLookupErrorsAreShort(t *testing.T) {
	r, asked := lookupTestResolver(t, refuseAll, refusal(t, strings.Repeat("é", 900), "x"+strings.Repeat("語", 100_000)))
	for name, look := range lookups {
		for _, again := range []bool{false, true} {
			_, err := look(r, t.Context(), "com.example.refused")
			if err == nil {
				t.Fatal("no error")
			}
			text := err.Error()
			if len(text) > 1000 || !utf8.ValidString(text) || strings.ContainsRune(text, utf8.RuneError) ||
				!strings.Contains(text, `"com.example.refused": API request failed (HTTP 400): éééé`) || !strings.Contains(text, "x語語語語") {
				t.Errorf("%s, again %t: %d bytes: %.2000s", name, again, len(text), text)
			}
		}
	}
	if asked.Load() != 1 {
		t.Errorf("asked %d times, want once for all %d", asked.Load(), len(lookups))
	}
	// Nor more of an error that quotes the lexicon.
	r, asked = lookupTestResolver(t, func(string) map[string]any {
		doc := spaceWith()
		doc["defs"].(map[string]any)["main"].(map[string]any)["key"] = strings.Repeat("a", 900_000)
		return doc
	}, "")
	for range 2 {
		if _, err := r.ResolveSpaceCollections(t.Context(), "com.example.space"); err == nil || len(err.Error()) > maxErrorText+3 || !strings.Contains(err.Error(), "space type key") {
			t.Errorf("got %.2000v", err)
		}
	}
	if asked.Load() != 1 {
		t.Errorf("asked %d times", asked.Load())
	}
	// What else is in an error doesn't stay.
	c := newLookupCache()
	before := heapInUse()
	for i := range 10 {
		lookup(t.Context(), c, fmt.Sprint(i), time.Hour, time.Hour, func(context.Context) (int, error) { return 0, &errorWithMore{more: make([]byte, 1<<20)} })
	}
	if kept := heapInUse() - before; kept > 1<<20 {
		t.Errorf("%d MB are kept with errors", kept>>20)
	}
	runtime.KeepAlive(c)
	// A short one stays as it is.
	r, _ = lookupTestResolver(t, refuseAll, refusal(t, "Forbidden", "not available"))
	_, err := r.ResolvePermissionSet(t.Context(), "com.example.refused")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Name != "Forbidden" || apiErr.Message != "not available" {
		t.Errorf("got %v", err)
	}
}

type errorWithMore struct{ more []byte }

func (e *errorWithMore) Error() string { return fmt.Sprintf("%d bytes were too many", len(e.more)) }

// That a caller went away says nothing about the name: the next one gets an answer.
func TestLookupsForgetCallersThatLeft(t *testing.T) {
	for name, look := range lookups {
		t.Run(name, func(t *testing.T) {
			var leave context.CancelFunc
			gone := make(chan bool)
			r, asked := lookupTestResolver(t, func(nsid string) map[string]any {
				if leave != nil {
					leave()
					<-gone
					return nil
				}
				if name == "space" {
					return spaceWith("com.example.record")
				}
				return setOf(map[string]any{"type": "permission", "resource": "space", "spaceType": "com.example.space"})
			}, "{}")
			ctx, cancel := context.WithCancel(t.Context())
			leave = cancel
			if _, err := look(r, ctx, "com.example.name"); !errors.Is(err, context.Canceled) {
				t.Fatalf("got %v, want a cancellation", err)
			}
			leave = nil
			close(gone)
			if n, err := look(r, t.Context(), "com.example.name"); n != 1 || err != nil {
				t.Errorf("the next caller gets %d, %v", n, err)
			}
			if asked.Load() != 2 {
				t.Errorf("asked %d times", asked.Load())
			}
		})
	}
	t.Run("authority", func(t *testing.T) {
		inner := &leavingDirectory{}
		d := NewLexiconResolverWithPLCURL("").dir.(*cacheDirectory)
		d.Inner = inner
		ctx, cancel := context.WithCancel(t.Context())
		inner.leave = cancel
		if _, err := d.LookupDID(ctx, lookupTestDID); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want a cancellation", err)
		}
		for range 2 {
			if ident, err := d.LookupDID(t.Context(), lookupTestDID); err != nil || ident.DID != lookupTestDID {
				t.Errorf("the next caller gets %v, %v", ident, err)
			}
		}
		if inner.asked != 2 {
			t.Errorf("asked %d times, want 2", inner.asked)
		}
	})
}

// leavingDirectory finds every DID, except that the first caller leaves meanwhile.
type leavingDirectory struct {
	leave context.CancelFunc
	asked int
}

func (d *leavingDirectory) LookupDID(ctx context.Context, did atmos.DID) (*identity.AtprotoIdentity, error) {
	d.asked++
	if leave := d.leave; leave != nil {
		d.leave = nil
		leave()
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &identity.AtprotoIdentity{DID: did.String()}, nil
}

// largeDirectory finds every DID, with a document that is large in one of three ways.
type largeDirectory struct{}

func (largeDirectory) LookupDID(_ context.Context, did atmos.DID) (*identity.AtprotoIdentity, error) {
	if strings.HasSuffix(did.String(), "0") {
		return nil, fmt.Errorf("unusable: %s", strings.Repeat("a", 1<<20))
	}
	if strings.HasSuffix(did.String(), "1") {
		return &identity.AtprotoIdentity{DID: did.String(), AlsoKnownAs: []string{strings.Repeat("a", 1<<20)}}, nil
	}
	// All but one of the keys are another's, and are left out.
	methods := make([]identity.DidDocVerificationMethod, 20_000)
	methods[0] = identity.DidDocVerificationMethod{Id: "#atproto", Controller: did.String()}
	ident := identity.ParseAtprotoIdentity(did.String(), nil, methods, nil)
	return &ident, nil
}

func TestAuthoritiesKeepLittleMemory(t *testing.T) {
	d := NewLexiconResolverWithPLCURL("").dir.(*cacheDirectory)
	d.Inner = largeDirectory{}
	before := heapInUse()
	for i := range 100 {
		ident, err := d.LookupDID(t.Context(), atmos.DID(fmt.Sprintf("did:web:n%d.example.com%d", i, i%10)))
		if i%10 == 0 && err == nil || i%10 != 0 && (err != nil || len(ident.AlsoKnownAs)+len(ident.Keys) != 1) {
			t.Fatalf("%v %.300v", ident == nil, err)
		}
	}
	if kept := heapInUse() - before; kept > 25<<20 {
		t.Errorf("%d MB are kept", kept>>20)
	}
	runtime.KeepAlive(d)
}

// An ordinary set is asked for once. One larger than any real one is used the same,
// but asked for again.
func TestOnlyLargeSetsAreNotKept(t *testing.T) {
	// app.bsky.authFullApp, the largest that is known, has 6.6 KB: 120 names of
	// methods and 10 of collections.
	names := func(n int) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = fmt.Sprintf("com.example.some.kind%06d", i)
		}
		return out
	}
	for _, tt := range []struct {
		names int
		asked int
	}{{130, 1}, {1000, 1}, {10_000, 2}} {
		r, asked := lookupTestResolver(t, func(string) map[string]any {
			return setOf(map[string]any{"type": "permission", "resource": "rpc", "lxm": names(tt.names)})
		}, "")
		for range 2 {
			ps, err := r.ResolvePermissionSet(t.Context(), "com.example.set")
			if err != nil || len(ps.Permissions[0].LXM) != tt.names {
				t.Fatalf("%d names: %.300v", tt.names, err)
			}
		}
		if int(asked.Load()) != tt.asked {
			t.Errorf("%d names: asked %d times, want %d", tt.names, asked.Load(), tt.asked)
		}
	}
}

// What was found stays longer than a failure.
func TestLookupsRunOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLookupCache()
		asked := 0
		find := func(name string, err error, wantAsked int) {
			t.Helper()
			_, got := lookup(t.Context(), c, name, time.Hour, time.Minute, func(context.Context) (string, error) { asked++; return name, err })
			if (got == nil) != (err == nil) || asked != wantAsked {
				t.Errorf("%s: %v, asked %d times, want %d", name, got, asked, wantAsked)
			}
		}
		no := errors.New("no")
		find("good", nil, 1)
		find("bad", no, 2)
		time.Sleep(59 * time.Second)
		find("good", nil, 2)
		find("bad", no, 2)
		time.Sleep(2 * time.Second)
		find("good", nil, 2)
		find("bad", no, 3)
		time.Sleep(time.Hour)
		find("good", nil, 4)
		synctest.Wait()
		if n, _ := c.answers.Size(); n != 1 {
			t.Errorf("%d are kept", n)
		}
	})
}

// What is kept is the same as what was found, and the bytes that are counted are about
// those that it uses.
func TestCompactCopies(t *testing.T) {
	set := func(doc string) func() any {
		return func() any {
			var ps lexschema.SchemaPermissionSet
			if err := json.Unmarshal([]byte(doc), &ps); err != nil {
				t.Fatal(err)
			}
			return &ps
		}
	}
	list := func(n int, item string) string { return "[" + strings.Repeat(item+",", n) + item + "]" }
	numbered := func(n int, format string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format+",", i) // different ones, as equal ones may share their memory
		}
		return "[" + strings.TrimSuffix(b.String(), ",") + "]"
	}
	langs := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `"a%d":"",`, i)
		}
		return `{` + b.String() + `"z":""}`
	}
	before := 0
	perm := func(fields string) string {
		return `{"type":"permission-set","permissions":[{"type":"permission","resource":"x"` + fields + `}]}`
	}
	for _, tt := range []struct {
		name string
		make func() any
	}{
		{"nothing", set(perm(""))},
		{"many permissions", set(`{"type":"permission-set","permissions":` + list(500, `{"type":"permission","resource":"x"}`) + `}`)},
		{"short methods", set(perm(`,"lxm":` + numbered(4000, `"%x"`)))},
		{"empty methods", set(perm(`,"lxm":` + list(6000, `""`)))},
		{"odd methods", set(perm(`,"lxm":` + numbered(1500, `"com.example.a%03x"`)))},
		{"languages", set(`{"type":"permission-set","permissions":[],"title:lang":` + langs(1000) + `,"detail:lang":` + langs(900) + `}`)},
		{"long text", set(`{"type":"permission-set","permissions":[],"title":"` + strings.Repeat("a", 100_000) + `"}`)},
		{"nil and empty lists", func() any {
			return []*SpacePermission{nil, {Type: "a"}, {Collection: []string{}, Manage: []string{""}}}
		}},
		{"spaces", func() any {
			var item any
			json.Unmarshal([]byte(`{"type":"permission","resource":"space","spaceType":"com.example.space","authority":"self","skey":"`+strings.Repeat(":", 500)+`","collection":["com.example.a","com.example.b"]}`), &item)
			doc := map[string]any{"defs": map[string]any{"main": map[string]any{"type": "permission-set", "permissions": []any{}}}}
			var all []any
			for range 200 {
				all = append(all, item)
			}
			doc["defs"].(map[string]any)["main"].(map[string]any)["permissions"] = all
			perms, err := SpacePermissionsFromLexicon("com.example.set", doc)
			if err != nil || len(perms) != 200 {
				t.Fatal(len(perms), err)
			}
			return perms
		}},
		{"authority", func() any {
			var methods []identity.DidDocVerificationMethod
			var services []identity.DidDocService
			for i := range 500 {
				// Those without a controller are left out, but not before there is room for them.
				methods = append(methods, identity.DidDocVerificationMethod{Id: fmt.Sprintf("#m%d", i), Type: "Multikey", PublicKeyMultibase: fmt.Sprint(i)})
				services = append(services, identity.DidDocService{Id: fmt.Sprintf("%0500d#s%d", i, i), Type: "X", ServiceEndpoint: fmt.Sprint(i)})
			}
			ident := identity.ParseAtprotoIdentity(lookupTestDID, []string{"at://a.example.com"}, methods, services)
			return &ident
		}},
	} {
		const n = 40
		kept := make([]any, n)
		counted := 0
		for i := range n + 1 {
			if i == 1 { // what is only set up once is
				before = heapInUse()
			}
			made := tt.make()
			c, bytes := untrusted.Compact(made)
			if !reflect.DeepEqual(c, made) {
				t.Errorf("%s: the copy is another", tt.name)
			}
			counted = bytes
			if i > 0 {
				kept[i-1] = c
			}
		}
		used := (heapInUse() - before) / n
		if used > counted*3/2+200 || counted > used*2+400 {
			t.Errorf("%s: %d bytes are counted, %d used", tt.name, counted, used)
		}
		t.Logf("%s: %d bytes are counted, %d used", tt.name, counted, used)
		runtime.KeepAlive(kept)
	}
}

// Large documents, lexicons and refusals are decoded a few at a time. Ordinary ones
// don't wait for those.
func TestLargeAnswersWaitForAPlace(t *testing.T) {
	untrustedtest.TakePlaces(t)
	const n = 100_000
	directory := func(doc string) *baseDirectory {
		return &baseDirectory{HTTPClient: http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(doc))}, nil
		})}}
	}
	if _, err := directory(`{"id":"`+lookupTestDID+`"}`).LookupDID(t.Context(), lookupTestDID); err != nil {
		t.Errorf("an ordinary document: %v", err)
	}
	untrustedtest.NeedsPlace(t, "a document", func(ctx context.Context) error {
		_, err := directory(`{"id":"`+lookupTestDID+`","x":"`+strings.Repeat("a", n)+`"}`).LookupDID(ctx, lookupTestDID)
		return err
	})
	for name, look := range lookups {
		r, _ := lookupTestResolver(t, func(nsid string) map[string]any {
			doc := setOf()
			if name == "space" {
				doc = spaceWith()
			}
			main := doc["defs"].(map[string]any)["main"].(map[string]any)
			switch nsid {
			case "com.example.large":
				main["x"] = strings.Repeat("a", n)
			case "com.example.control": // small as CBOR, but not as JSON
				main["x"] = strings.Repeat("\x01", 20_000)
			}
			return doc
		}, "")
		if _, err := look(r, t.Context(), "com.example.ordinary"); err != nil {
			t.Errorf("an ordinary %s: %v", name, err)
		}
		untrustedtest.NeedsPlace(t, "a lexicon with a "+name, func(ctx context.Context) error {
			_, err := look(r, ctx, "com.example.large")
			return err
		})
		untrustedtest.NeedsPlace(t, "a lexicon with a "+name+" that is large as JSON", func(ctx context.Context) error {
			_, err := look(r, ctx, "com.example.control")
			return err
		})
	}
	for _, status := range []int{200, 400} {
		r, _ := lookupTestResolver(t, refuseAll, "")
		r.httpClient = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(strings.Repeat("a", n)))}, nil
		})}
		untrustedtest.NeedsPlace(t, fmt.Sprintf("an answer with status %d", status), func(ctx context.Context) error {
			_, err := r.ResolvePermissionSet(ctx, "com.example.large")
			return err
		})
	}
}
