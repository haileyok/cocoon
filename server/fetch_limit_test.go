package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos"
)

// fetchFrom counts n documents for the client at ip.
func fetchFrom(s *Server, ip string, n int) {
	for range n {
		s.fetchLimits.countClient(fetchRule, "", ip, s.limitNow())
	}
}

// Requests without a login can name anyone as their issuer, whose document has to be
// fetched then. An address gets as many as it has requests in the reference.
func TestFetchLimit(t *testing.T) {
	fetched := 0
	s, _ := documentServer(t, func(host string) string { fetched++; return `{"id":"did:web:` + host + `"}` })
	now := time.Unix(1_800_000_000, 0)
	s.limitClock = func() time.Time { return now }
	key := newK256Key(t)
	send := func(kind, ip, host string) *httptest.ResponseRecorder {
		did := "did:web:" + host
		var r *http.Request
		if kind == "read" {
			ref := space.Ref{Authority: atmos.DID(did).String(), Type: "com.example.board", Skey: "self"}
			credential, err := space.CreateSpaceToken(space.TokenCredential, space.CreateTokenOpts{Iss: did, Sub: ref.String(), KeyID: key.PublicKey().DIDKey()}, key)
			if err != nil {
				t.Fatal(err)
			}
			r = httptest.NewRequest("GET", "/xrpc/com.atproto.space.listRecords?space="+ref.String()+"&repo="+did, nil)
			r.Header.Set("Authorization", space.CredentialScheme+" "+credential)
		} else {
			token := mintServiceAuthToken(t, key.Bytes(), did, s.config.Did, "com.atproto.space."+kind, now.Add(time.Minute))
			r = httptest.NewRequest("POST", "/xrpc/com.atproto.space."+kind, strings.NewReader("{}"))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer "+token)
		}
		r.RemoteAddr = ip + ":1"
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w
	}
	for i, kind := range []string{"read", "notifyRepoUpdate", "notifyCredentialsRevoked"} {
		ip, other := fmt.Sprintf("192.0.2.%d", 1+i), fmt.Sprintf("198.51.100.%d", 1+i)
		expect := func(when string, w *httptest.ResponseRecorder, limited bool, want int) {
			t.Helper()
			if limited != (w.Code == 429) || limited && (!strings.Contains(w.Body.String(), `"error":"RateLimitExceeded","message":"Rate Limit Exceeded"`) || w.Header().Get("Retry-After") != "300") ||
				!limited && (w.Code != 401 || w.Header().Get("RateLimit-Limit") != "") {
				t.Errorf("%s, %s: %d %s %v", kind, when, w.Code, w.Body, w.Header())
			}
			if fetched != want {
				t.Errorf("%s, %s: %d documents fetched, want %d", kind, when, fetched, want)
			}
			fetched = 0
		}
		fetchFrom(s, ip, 2999)
		host := func(n int) string { return fmt.Sprintf("n%d.example.com", 10*i+n) }
		expect("the 3,000th", send(kind, ip, host(1)), false, 1)
		expect("one more", send(kind, ip, host(2)), true, 0)
		expect("one that is known", send(kind, ip, host(1)), false, 0)
		expect("another address", send(kind, other, host(2)), false, 1)
		now = now.Add(5 * time.Minute)
		expect("after five minutes", send(kind, ip, host(3)), false, 1)
	}
}

// The documents of apps count as well, and the accounts' that ask for a credential.
func TestFetchLimitForCredentials(t *testing.T) {
	a := newAttestNet(t)
	s := a.authority.s
	s.passport = identity.NewPassport(a.net.http, identity.NewMemCache(100), identity.WithPlcURL(a.net.dir.srv.URL))
	now := time.Now()
	s.limitClock = func() time.Time { return now }
	app := a.net.newMockClientApp(clientAppOpts{})
	app.installOn(a.authority)
	sp := createSpace(t, a.alice, spaceOpts{members: []*actor{a.dan}, policy: memberPolicy(map[string]any{"allowedApps": []string{a.app.clientID, app.clientID}})})
	mustOK(t, a.attestExchange(t, sp, a.app.attest(t, a.hostAud(), attestOpts{})))

	fetchFrom(s, "127.0.0.1", 3000)
	mustOK(t, a.attestExchange(t, sp, a.app.attest(t, a.hostAud(), attestOpts{}))) // all known
	limited := func(what string, r xres) {
		t.Helper()
		if r.status != 429 || r.errName() != "RateLimitExceeded" {
			t.Errorf("%s: %d %s", what, r.status, r.raw)
		}
	}
	limited("another app", a.attestExchange(t, sp, app.attest(t, a.hostAud(), attestOpts{})))

	// With room for one, the app's metadata is fetched, but not its keys.
	now = now.Add(5 * time.Minute)
	fetchFrom(s, "127.0.0.1", 2999)
	limited("an app's keys", a.attestExchange(t, sp, app.attest(t, a.hostAud(), attestOpts{})))

	s.passport.BustDoc(t.Context(), a.dan.did)
	limited("the account", a.attestExchange(t, sp, a.app.attest(t, a.hostAud(), attestOpts{})))
}
