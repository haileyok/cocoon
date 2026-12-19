package server

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/oauth/provider"
)

// What a pushed authorization request leaves in the replay caches doesn't grow with its
// client_id, neither for its DPoP proof nor for a client assertion.
func TestParLeavesLittleInMemory(t *testing.T) {
	// In a process of its own. In this one servers of earlier tests go meanwhile, with 5 MB
	// each. On a busy machine that was 32 MB once, as much as if every client_id was kept.
	const own = "COCOON_TEST_PAR_MEMORY"
	if os.Getenv(own) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestParLeavesLittleInMemory$", "-test.count=1")
		cmd.Env = append(os.Environ(), own+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	setLimit(t, &parPublicLimit, 1000)
	setLimit(t, &parBytesLimit, 1<<30)
	s := newTestServer(t)
	attachOauthProvider(t, s)
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	// The body has it twice, once in the client_id, so this is nearly all it may be.
	redirect := func(i int) string { return fmt.Sprintf("http://127.0.0.1/%d/%s", i, strings.Repeat("a", 49_000)) }
	clientID := func(i int) string {
		return "http://localhost?scope=atproto&redirect_uri=" + redirect(i)
	}
	const n, most = 300, 10_000
	for _, tt := range []struct {
		name string
		push func(t *testing.T, i int)
	}{
		{"proofs", func(t *testing.T, i int) {
			form, _ := url.ParseQuery(parForm(redirect(i)))
			form.Set("client_id", clientID(i))
			proof := newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)
			if rec := pushPar(t, s, form, proof); rec.Code != 201 {
				t.Fatalf("%d %.300s", rec.Code, rec.Body)
			}
		}},
		{"assertions", func(t *testing.T, i int) {
			auth := &provider.ClientAuth{Method: "private_key_jwt", Jti: fmt.Sprint(i)}
			if err := s.oauthProvider.ConsumeParAssertion(clientID(i), auth); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			attachOauthProvider(t, s)
			for i := range n {
				tt.push(t, i)
			}
			held := heap()
			attachOauthProvider(t, s) // with empty caches
			if each := (held - heap()) / n; each > most {
				t.Errorf("%d bytes are kept for each", each)
			}
		})
	}
}
