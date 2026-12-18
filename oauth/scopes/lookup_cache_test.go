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
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/lexschema"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const lookupTestDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

// lookupTestResolver finds the authority of every name, and gets every lexicon from
// answer. If answer returns nil, the authority's server refuses with refusal instead.
// The count is of the lexicons it asked for.
func lookupTestResolver(t *testing.T, answer func(nsid string) map[string]any, refusal string) (*LexiconResolver, *int) {
	t.Helper()
	asked := new(int)
	r := NewLexiconResolverWithDirectory(mockDirectory{lookupTestDID: &identity.AtprotoIdentity{DID: lookupTestDID,
		Services: map[string]identity.ServiceEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: "https://pds.example.com"}}}})
	dns := lexiconTestDNS(t, lookupTestDID)
	r.dns.Resolver = net.Resolver{PreferGo: true, Dial: dns.Dial}
	r.SetLocalLexiconReader(func(ctx context.Context, _ atmos.DID, nsid atmos.NSID) ([]byte, bool, error) {
		*asked++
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
	if *asked != len(lookups) {
		t.Errorf("asked %d times, want once for each of %d", *asked, len(lookups))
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
	if *asked != 1 {
		t.Errorf("asked %d times", *asked)
	}
	// What else is in an error doesn't stay.
	c := newLookupCache()
	before := heapInUse()
	for i := range 10 {
		lookup(t.Context(), c, fmt.Sprint(i), time.Hour, time.Hour, func() (int, error) { return 0, &errorWithMore{more: make([]byte, 1<<20)} })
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
			r, asked := lookupTestResolver(t, func(nsid string) map[string]any {
				if leave != nil {
					leave()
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
			if n, err := look(r, t.Context(), "com.example.name"); n != 1 || err != nil {
				t.Errorf("the next caller gets %d, %v", n, err)
			}
			if *asked != 2 {
				t.Errorf("asked %d times", *asked)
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
	if d.leave != nil {
		d.leave()
		d.leave = nil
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
		if *asked != tt.asked {
			t.Errorf("%d names: asked %d times, want %d", tt.names, *asked, tt.asked)
		}
	}
}

// What has run out goes on its own, also if nobody looks anything up any more.
func TestLookupsRunOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newLookupCache()
		asked := 0
		find := func(name string, err error) {
			t.Helper()
			_, got := lookup(t.Context(), c, name, time.Hour, time.Minute, func() (string, error) { asked++; return name, err })
			if (got == nil) != (err == nil) {
				t.Errorf("%s: %v", name, got)
			}
		}
		expect := func(wantAsked, wantKept int) {
			t.Helper()
			synctest.Wait()
			c.mu.Lock()
			defer c.mu.Unlock()
			if asked != wantAsked || c.answers.Len() != wantKept || (c.bytes == 0) != (wantKept == 0) || (c.sweeper == nil) != (wantKept == 0) {
				t.Errorf("asked %d times, %d kept with %d bytes, sweeper %v; want %d and %d", asked, c.answers.Len(), c.bytes, c.sweeper != nil, wantAsked, wantKept)
			}
		}
		for range 2 {
			for range 3 {
				find("good", nil)
				find("bad", errors.New("no"))
			}
			before := asked
			expect(before, 2)
			time.Sleep(59 * time.Second)
			find("good", nil)
			find("bad", errors.New("no"))
			expect(before, 2)
			time.Sleep(2 * time.Second)
			find("bad", errors.New("no")) // again
			expect(before+1, 2)
			time.Sleep(3 * time.Minute)
			expect(before+1, 1)
			time.Sleep(time.Hour)
			expect(before+1, 0)
		}
		expect(6, 0)

		// Between two sweeps, one that ran out is still there, but not used.
		find("good", nil)
		time.Sleep(30 * time.Second)
		find("bad", errors.New("no"))
		time.Sleep(61 * time.Second)
		expect(8, 2)
		find("bad", errors.New("no"))
		expect(9, 2)
	})
}

// When there is no room, what has run out goes first, then what was used least recently.
func TestLookupsMakeRoom(t *testing.T) {
	for _, tt := range []struct {
		name  string
		value string
		room  int
	}{
		{"entries", "", lookupCacheEntries},
		{"bytes", strings.Repeat("a", 100_000), lookupCacheBytes / (100_000 + lookupEntryBytes + 8)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newLookupCache()
				add := func(name string, ttl time.Duration) {
					c.put(fmt.Sprintf("%-8s", name), lookupAnswer{value: tt.value}, ttl)
				}
				has := func(name string) bool { _, ok := c.get(fmt.Sprintf("%-8s", name)); return ok }
				add("used", time.Hour)
				add("unused", time.Hour)
				add("short", time.Second)
				for i := range tt.room - 3 {
					add(fmt.Sprint(i), time.Hour)
				}
				if !has("used") || !has("short") || c.answers.Len() != tt.room {
					t.Fatalf("%d of %d are kept", c.answers.Len(), tt.room)
				}
				time.Sleep(2 * time.Second)
				add("new", time.Hour)
				if c.answers.Len() != tt.room || !has("used") || has("short") {
					t.Errorf("%d kept, want the one that ran out to go", c.answers.Len())
				}
				add("newer", time.Hour)
				if c.answers.Len() != tt.room || has("unused") || !has("used") || !has("0") || !has("new") || !has("newer") {
					t.Errorf("%d kept, want the least recently used to go", c.answers.Len())
				}
				// The same names again take no more.
				before := c.bytes
				for range 3 {
					add("new", time.Hour)
				}
				if c.answers.Len() != tt.room || c.bytes != before || c.bytes > lookupCacheBytes {
					t.Errorf("%d kept with %d bytes, before %d", c.answers.Len(), c.bytes, before)
				}
				// One that is too large replaces what there was, and costs the others nothing.
				c.put("new     ", lookupAnswer{value: strings.Repeat("a", lookupMaxBytes)}, time.Hour)
				if has("new") || !has("used") || c.answers.Len() != tt.room-1 {
					t.Errorf("%d kept after one that is too large", c.answers.Len())
				}
			})
		})
	}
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
			c, bytes := compactCopy(reflect.ValueOf(made))
			if !reflect.DeepEqual(c.Interface(), made) {
				t.Errorf("%s: the copy is another", tt.name)
			}
			counted = bytes
			if i > 0 {
				kept[i-1] = c.Interface()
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
