package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos"
)

// documentServer is a server whose DID documents come from doc.
func documentServer(t *testing.T, doc func(host string) string) (*Server, func(host string) (int, string)) {
	t.Helper()
	s, _ := endpointTestServer(t)
	s.passport = identity.NewPassport(&http.Client{Transport: handleUpdateRoundTripper(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(doc(r.URL.Host)))}, nil
	})}, identity.NewMemCache(10_000))
	key := newK256Key(t)
	// read asks for a record with a space credential, which is checked with the
	// document of whoever is named as the authority. It takes no account.
	return s, func(host string) (int, string) {
		ref := space.Ref{Authority: atmos.DID("did:web:" + host).String(), Type: "com.example.board", Skey: "self"}
		credential, err := space.CreateSpaceToken(space.TokenCredential, space.CreateTokenOpts{Iss: ref.Authority, Sub: ref.String(), KeyID: key.PublicKey().DIDKey()}, key)
		if err != nil {
			t.Error(err)
		}
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.space.getRecord?space="+ref.String()+"&repo=did:web:a.example.com&collection=com.example.post&rkey=a", "",
			map[string]string{"Authorization": space.CredentialScheme + " " + credential})
		return w.Code, w.Body.String()
	}
}

func largeDocument(host string) string {
	head := `{"id":"did:web:` + host + `","verificationMethod":[`
	return head + strings.Repeat("{},", (untrusted.MaxText-len(head)-4)/3) + "{}]}"
}

// Many large documents at once don't take many times the memory of one, and little
// of them stays.
func TestManyLargeDocumentsAtOnce(t *testing.T) {
	// Otherwise it depends on what other tests have left how much garbage is counted.
	defer debug.SetGCPercent(debug.SetGCPercent(10))
	_, read := documentServer(t, largeDocument)
	var m runtime.MemStats
	heap := func() int {
		runtime.ReadMemStats(&m)
		return int(m.HeapAlloc)
	}
	runtime.GC()
	before, most := heap(), 0
	done, watched := make(chan bool), make(chan bool)
	go func() {
		defer close(watched)
		for {
			most = max(most, heap()-before)
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	var requests sync.WaitGroup
	for i := range 60 {
		requests.Go(func() {
			if code, body := read(fmt.Sprintf("n%d.example.com", i)); code != 401 || !strings.Contains(body, "missing or bad key") {
				t.Errorf("%d %.300s", code, body)
			}
		})
	}
	requests.Wait()
	close(done)
	<-watched
	if most > 600<<20 {
		t.Errorf("%d MB were used", most>>20)
	}
	runtime.GC()
	if kept := heap() - before; kept > 50<<20 {
		t.Errorf("%d MB are kept", kept>>20)
	}
	t.Logf("at most %d MB, %d MB kept", most>>20, (heap()-before)>>20)
}

// A document larger than the reference takes gets its answers.
func TestDocumentTooLarge(t *testing.T) {
	s, read := documentServer(t, func(host string) string { return largeDocument(host) + strings.Repeat(" ", 100) })
	if code, body := read("large.example.com"); code != 401 || body != `{"error":"BadJwt","message":"Invalid credential token: Response too large"}` {
		t.Errorf("a space credential: %d %s", code, body)
	}
	for method, input := range map[string]string{
		"com.atproto.server.createAccount":   `{"handle":"large.pds.test","did":"did:web:large.example.com"}`,
		"com.atproto.space.notifyRepoUpdate": `{}`,
	} {
		token := mintServiceAuthToken(t, newK256Key(t).Bytes(), "did:web:large.example.com", s.config.Did, method, time.Now().Add(time.Minute))
		w := serve(s, http.MethodPost, "/xrpc/"+method, input, map[string]string{"Authorization": "Bearer " + token})
		var body map[string]string
		if json.Unmarshal(w.Body.Bytes(), &body); w.Code != 500 || body["error"] != "InternalServerError" || body["message"] != "Internal Server Error" {
			t.Errorf("a service token for %s: %d %s", method, w.Code, w.Body)
		}
	}
}

// The services from the settings are looked up once, however many other documents are.
func TestConfiguredServicesStay(t *testing.T) {
	var mu sync.Mutex
	asked := map[string]int{}
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		did := r.URL.Path[1:]
		mu.Lock()
		asked[did]++
		mu.Unlock()
		fmt.Fprintf(w, `{"id":%q,"x":%q}`, did, strings.Repeat("a", 50_000))
	}))
	t.Cleanup(plc.Close)
	services := []string{"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "did:plc:cccccccccccccccccccccccc"}
	s := newServerFromArgsWithLogger(t, "test", slog.New(slog.DiscardHandler), func(a *Args) {
		a.PlcURL = plc.URL
		a.FallbackProxy, a.ModProxy, a.ReportProxy = services[0]+"#bsky_appview", services[1]+"#atproto_labeler", services[2]+"#reports"
	})
	fetch := func(did string) {
		if _, err := s.passport.FetchDoc(t.Context(), did); err != nil {
			t.Fatal(err)
		}
	}
	for _, did := range services {
		fetch(did)
	}
	for i := range 1000 { // more than there is room for
		fetch("did:plc:" + strings.NewReplacer("0", "a", "1", "b", "8", "c", "9", "d").Replace(fmt.Sprintf("%024d", i)))
	}
	for _, did := range services {
		fetch(did)
		if asked[did] != 1 {
			t.Errorf("%s was asked for %d times", did, asked[did])
		}
	}
}
