package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/haileyok/cocoon/internal/untrusted/untrustedtest"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// docOf is a document for did of size bytes, or a little less, full of item.
func docOf(did, item string, size int) string {
	head := `{"id":"` + did + `","verificationMethod":[`
	return head + strings.Repeat(item+",", (size-len(head)-len(item)-2)/(len(item)+1)) + item + `]}`
}

func webHosts(doc func(host string) io.Reader) *http.Client {
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(doc(r.URL.Host))}, nil
	})}
}

func heapInUse() int {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int(m.HeapAlloc)
}

// What a document takes in memory depends on what is in it, and other servers decide
// that. The cache keeps a limited amount of it all the same.
func TestDocumentsKeepLittleMemory(t *testing.T) {
	for _, item := range []string{`{}`, `{"id":"#a","type":"b"}`, `{"id":"` + strings.Repeat("a", 2000) + `"}`} {
		p := NewPassport(webHosts(func(host string) io.Reader {
			return strings.NewReader(docOf("did:web:"+host, item, 500<<10))
		}), NewMemCache(10_000))
		before := heapInUse()
		for i := range 40 {
			if _, err := p.FetchDoc(t.Context(), fmt.Sprintf("did:web:n%d.example.com", i)); err != nil {
				t.Fatal(err)
			}
		}
		if kept := heapInUse() - before; kept > 5<<20 {
			t.Errorf("%.20s: %d MB are kept", item, kept>>20)
		}
		runtime.KeepAlive(p)
	}
}

// Nor do many that are just small enough to be kept take more than the cache may.
func TestDocumentsKeepLittleMemoryTogether(t *testing.T) {
	p := NewPassport(webHosts(func(host string) io.Reader {
		return strings.NewReader(docOf("did:web:"+host, `{"id":"#a","type":"b"}`, 15<<10))
	}), NewMemCache(10_000))
	before := heapInUse()
	for i := range 2000 {
		if _, err := p.FetchDoc(t.Context(), fmt.Sprintf("did:web:n%d.example.com", i)); err != nil {
			t.Fatal(err)
		}
	}
	if kept := heapInUse() - before; kept > 45<<20 {
		t.Errorf("%d MB are kept", kept>>20)
	}
	runtime.KeepAlive(p)
}

// As in the reference, a document of more than 512 KB counts as one that couldn't be
// fetched.
func TestDocumentsHaveALimit(t *testing.T) {
	for _, size := range []int{untrusted.MaxText, untrusted.MaxText + 1} {
		p := NewPassport(webHosts(func(host string) io.Reader {
			head := `{"id":"did:web:` + host + `","x":"`
			return strings.NewReader(head + strings.Repeat("a", size-len(head)-2) + `"}`)
		}), NewMemCache(10))
		_, err := p.FetchDoc(t.Context(), "did:web:a.example.com")
		var status *FetchStatusError
		var mismatch *DidDocIdMismatchError
		if (err != nil) != (size > untrusted.MaxText) || errors.As(err, &status) || errors.As(err, &mismatch) {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
}

// Servers that answer slowly keep nobody else waiting, however many and however large
// their documents are.
func TestSlowDocumentsHoldNothing(t *testing.T) {
	const did = "did:web:quick.example.com"
	started := make(chan bool)
	p := NewPassport(webHosts(func(host string) io.Reader {
		doc := docOf("did:web:"+host, "{}", 500<<10)
		if host == "quick.example.com" {
			return strings.NewReader(doc)
		}
		return io.MultiReader(strings.NewReader(doc[:400<<10]), readerFunc(func([]byte) (int, error) {
			started <- true
			<-t.Context().Done()
			return 0, io.ErrUnexpectedEOF
		}))
	}), NewMemCache(10))
	for i := range 50 {
		go p.FetchDoc(t.Context(), fmt.Sprintf("did:web:n%d.example.com", i))
	}
	for range 50 {
		<-started
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if doc, err := p.FetchDoc(ctx, did); err != nil || doc.Id != did {
		t.Error(err)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(b []byte) (int, error) { return f(b) }

// What strangers have looked up can't push out the services this server is configured
// with, and those are asked for again only when their time is up.
func TestConfiguredDocumentsStay(t *testing.T) {
	const appView = "did:web:appview.example.com"
	asked := 0
	p := NewPassport(webHosts(func(host string) io.Reader {
		if host == "appview.example.com" {
			asked++
		}
		return strings.NewReader(`{"id":"did:web:` + host + `","service":[{"id":"#x"}]}`)
	}), NewMemCache(20, appView))
	for i := range 100 {
		for _, did := range []string{fmt.Sprintf("did:web:n%d.example.com", i), fmt.Sprintf("did:web:m%d.example.com", i)} {
			if _, err := p.FetchDoc(t.Context(), did); err != nil {
				t.Fatal(err)
			}
		}
		if i%50 == 0 {
			if doc, err := p.FetchDoc(t.Context(), appView); err != nil || doc.Id != appView || len(doc.Service) != 1 {
				t.Fatal(doc, err)
			}
		}
	}
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
	if err := p.BustDoc(t.Context(), appView); err != nil {
		t.Fatal(err)
	}
	if _, err := p.FetchDoc(t.Context(), appView); err != nil || asked != 2 {
		t.Errorf("asked %d times after the document was dropped, %v", asked, err)
	}
}

// A document from the cache is the one that was fetched, also with the fields that the
// type doesn't have.
func TestCachedDocumentsAreWhole(t *testing.T) {
	const raw = `{"@context":["https://www.w3.org/ns/did/v1"],"id":"did:web:a.example.com","alsoKnownAs":["at://a.example.com"],"extra":{"b":[1]},"verificationMethod":[{"id":"#atproto","type":"Multikey","controller":"did:web:a.example.com","publicKeyMultibase":"z"}],"service":[{"id":"#x","type":"X","serviceEndpoint":"https://x"}]}`
	asked := 0
	p := NewPassport(webHosts(func(string) io.Reader { asked++; return strings.NewReader(raw) }), NewMemCache(10))
	for range 2 {
		doc, err := p.FetchDoc(t.Context(), "did:web:a.example.com")
		if err != nil {
			t.Fatal(err)
		}
		if b, err := json.Marshal(doc); err != nil || string(b) != raw || len(doc.Context) != 1 || doc.AlsoKnownAs[0] != "at://a.example.com" ||
			doc.VerificationMethods[0].PublicKeyMultibase != "z" || doc.Service[0].ServiceEndpoint != "https://x" {
			t.Errorf("got %s, %v", b, err)
		}
	}
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
}

// Large documents are decoded a few at a time. Ordinary ones don't wait for those.
func TestLargeDocumentsWaitForAPlace(t *testing.T) {
	untrustedtest.TakePlaces(t)
	size := 10_000
	p := NewPassport(webHosts(func(host string) io.Reader {
		return strings.NewReader(docOf("did:web:"+host, `{"id":"#a","type":"b"}`, size))
	}), NewMemCache(10))
	if _, err := p.FetchDoc(t.Context(), "did:web:a.example.com"); err != nil {
		t.Error(err)
	}
	size = 100_000
	untrustedtest.NeedsPlace(t, "a document", func(ctx context.Context) error {
		_, err := p.FetchDoc(ctx, "did:web:b.example.com")
		return err
	})
}

// What is kept of a document runs out after five minutes, and its text counts too.
func TestDocumentsRunOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const did, service = "did:web:a.example.com", "did:web:b.example.com"
		mc := NewMemCache(10, service+"#svc")
		for _, name := range []string{did, service} {
			_ = mc.PutDoc(name, &DidDoc{Id: name})
		}
		time.Sleep(4 * time.Minute)
		for _, name := range []string{did, service} {
			if _, ok := mc.GetDoc(name); !ok {
				t.Errorf("%s is gone after 4 minutes", name)
			}
		}
		time.Sleep(2 * time.Minute)
		for _, name := range []string{did, service} {
			if _, ok := mc.GetDoc(name); ok {
				t.Errorf("%s is there after 6 minutes", name)
			}
		}
		time.Sleep(time.Minute) // until nothing is kept
	})
	var small, large DidDoc
	if err := json.Unmarshal([]byte(`{"id":"did:web:a.example.com"}`), &small); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"id":"did:web:a.example.com","x":"`+strings.Repeat("a", 10_000)+`"}`), &large); err != nil {
		t.Fatal(err)
	}
	if n := large.memory() - small.memory(); n < 10_000 {
		t.Errorf("10,000 bytes of text count as %d", n)
	}
	// And so does what was decoded from it, which is a copy.
	named := small
	named.Id += strings.Repeat("a", 10_000)
	if n := named.memory() - small.memory(); n < 10_000 {
		t.Errorf("10,000 bytes in a member count as %d", n)
	}
}
