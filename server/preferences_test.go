package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
)

const testPreferencesAudience = "did:web:appview.test%23view"

func storePreferences(t *testing.T, s *Server, did, raw string) {
	t.Helper()
	if err := s.db.Exec(context.Background(), "UPDATE repos SET preferences = ? WHERE did = ?", nil, []byte(raw), did).Error; err != nil {
		t.Fatal(err)
	}
}

func storedPreferences(t *testing.T, s *Server, did string) string {
	t.Helper()
	repo, err := s.getRepoActorByDid(context.Background(), did)
	if err != nil {
		t.Fatal(err)
	}
	return string(repo.Preferences)
}

func sameJSON(t *testing.T, got, want string) bool {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Fatalf("%v: %s", err, got)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("%v: %s", err, want)
	}
	return reflect.DeepEqual(g, w)
}

func sessionHeader(t *testing.T, s *Server, did string) map[string]string {
	t.Helper()
	repo, err := s.getRepoActorByDid(context.Background(), did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(context.Background(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"Authorization": "Bearer " + session.AccessToken}
}

// A putPreferences the server can't use must leave what is stored alone: it
// used to replace all of an account's preferences with whatever came.
func TestPutPreferencesRefusesBadInput(t *testing.T) {
	const stored = `{"preferences":[{"$type":"app.bsky.actor.defs#savedFeedsPrefV2","items":[]}]}`
	s, account := endpointTestServer(t)
	auth := sessionHeader(t, s, account.Did)
	storePreferences(t, s, account.Did, stored)
	for body, want := range map[string]string{
		`{}`:                              `{"error":"InvalidRequest","message":"Missing required key \"preferences\" at $"}`,
		`[]`:                              `{"error":"InvalidRequest","message":"Expected object value type (got []) at $"}`,
		`{"preferences":null}`:            `{"error":"InvalidRequest","message":"Expected array value type (got null) at $.preferences"}`,
		`{"preferences":{}}`:              `{"error":"InvalidRequest","message":"Expected array value type (got {}) at $.preferences"}`,
		`{"preferences":[{"a":1}]}`:       `{"error":"InvalidRequest","message":"Expected an object which includes the \"$type\" property value type (got {\"a\": ...}) at $.preferences[0]"}`,
		`{"preferences":[{"$type":"a"}]}`: `{"error":"InvalidRequest","message":"Some preferences are not in the app.bsky namespace"}`,
		`{"preferences":[{"$type":"app.bsky.actor.defs#adultContentPref","enabled":"yes"}]}`: `{"error":"InvalidRequest","message":"Expected boolean value type (got \"yes\") at $.preferences[0].enabled"}`,
		`{"preferences":`:      `{"error":"SyntaxError","message":"Unexpected end of JSON input"}`,
		`null`:                 `{"error":"SyntaxError","message":"Unexpected token 'n', \"null\" is not valid JSON"}`,
		`{"preferences":[]} x`: `{"error":"SyntaxError","message":"Unexpected non-whitespace character after JSON at position 19 (line 1 column 20)"}`,
	} {
		w := serve(s, "POST", "/xrpc/app.bsky.actor.putPreferences", body, auth)
		if w.Code != 400 || !sameJSON(t, w.Body.String(), want) {
			t.Errorf("%s\ngot  %d %s\nwant 400 %s", body, w.Code, w.Body, want)
		}
		if got := storedPreferences(t, s, account.Did); got != stored {
			t.Fatalf("%s changed the stored preferences to %s", body, got)
		}
	}

	for contentType, want := range map[string]string{
		"":           `{"error":"InvalidRequest","message":"Request encoding (Content-Type) required but not provided"}`,
		"text/plain": `{"error":"InvalidRequest","message":"Wrong request encoding (Content-Type): text/plain"}`,
	} {
		r := httptest.NewRequest("POST", "/xrpc/app.bsky.actor.putPreferences", strings.NewReader(`{"preferences":[]}`))
		r.Header.Set("Authorization", auth["Authorization"])
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		if w.Code != 400 || !sameJSON(t, w.Body.String(), want) {
			t.Errorf("content type %q: %d %s", contentType, w.Code, w.Body)
		}
	}
	if w := serve(s, "POST", "/xrpc/app.bsky.actor.putPreferences", "", auth); w.Code != 400 {
		t.Errorf("no body: %d %s", w.Code, w.Body)
	}
	if got := storedPreferences(t, s, account.Did); got != stored {
		t.Fatalf("stored preferences are now %s", got)
	}
}

func TestPutPreferencesReplacesOnlyItsNamespace(t *testing.T) {
	const put = "/xrpc/app.bsky.actor.putPreferences"
	const (
		foreign = `{"$type":"com.example.pref","a":1}`
		untyped = `{"a":1}`
		details = `{"$type":"app.bsky.actor.defs#personalDetailsPref","birthDate":"2000-01-01T00:00:00.000Z"}`
		old     = `{"$type":"app.bsky.actor.defs#oldPref"}`
		age     = `{"$type":"app.bsky.actor.defs#declaredAgePref","isOverAge13":false}`
		future  = `{"$type":"app.bsky.actor.defs#futurePref","a":[1.5,null]}`
	)
	s, account := endpointTestServer(t)
	auth := sessionHeader(t, s, account.Did)

	storePreferences(t, s, account.Did, `{"preferences":[`+foreign+`,`+old+`,`+untyped+`,`+details+`,`+age+`]}`)
	body := `{"preferences":[` + future + `,` + age + `,{"$type":"app.bsky.actor.defs#feedViewPref","feed":"home"}]}`
	if w := serve(s, "POST", put, body, auth); w.Code != 200 || w.Body.Len() != 0 {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	want := `{"preferences":[` + foreign + `,` + untyped + `,` + future + `,{"$type":"app.bsky.actor.defs#feedViewPref","feed":"home","hideRepliesByUnfollowed":true}]}`
	if got := storedPreferences(t, s, account.Did); !sameJSON(t, got, want) {
		t.Fatalf("stored\n%s\nwant\n%s", got, want)
	}

	// An OAuth client neither sees nor touches the personal details.
	storePreferences(t, s, account.Did, `{"preferences":[`+details+`,`+old+`]}`)
	for _, tc := range []struct {
		body string
		want int
	}{{`{"preferences":[` + details + `]}`, 400}, {`{"preferences":[` + future + `]}`, 200}} {
		if err := s.db.Exec(context.Background(), "DELETE FROM oauth_tokens", nil).Error; err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", put, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		setProxyTestOAuth(t, s, r, account.Did, "rpc:app.bsky.actor.putPreferences?aud="+testPreferencesAudience)
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("OAuth put %s: %d %s", tc.body, w.Code, w.Body)
		}
	}
	if got, want := storedPreferences(t, s, account.Did), `{"preferences":[`+details+`,`+future+`]}`; !sameJSON(t, got, want) {
		t.Fatalf("after an OAuth put\n%s\nwant\n%s", got, want)
	}

	// What older versions stored must not get in the way of a new put.
	for _, odd := range []string{`{}`, `{"preferences":null}`, `{"preferences":{}}`, `[]`, `null`, ``} {
		storePreferences(t, s, account.Did, odd)
		if w := serve(s, "POST", put, `{"preferences":[`+future+`]}`, auth); w.Code != 200 {
			t.Fatalf("put over %q: %d %s", odd, w.Code, w.Body)
		}
		if got := storedPreferences(t, s, account.Did); !sameJSON(t, got, `{"preferences":[`+future+`]}`) {
			t.Fatalf("put over %q stored %s", odd, got)
		}
	}
}

func TestGetPreferences(t *testing.T) {
	const get = "/xrpc/app.bsky.actor.getPreferences"
	const (
		details = `{"$type":"app.bsky.actor.defs#personalDetailsPref","birthDate":"2000-01-01T00:00:00.000Z"}`
		// Values that putPreferences no longer takes.
		invalid = `{"$type":"app.bsky.actor.defs#adultContentPref","enabled":"yes"}`
		dotted  = `{"$type":"app.bsky.actor.defs.adultContentPref","enabled":false}`
		adult   = `{"isOverAge13":true,"isOverAge16":true,"isOverAge18":true,"$type":"app.bsky.actor.defs#declaredAgePref"}`
		unknown = `{"isOverAge13":false,"isOverAge16":false,"isOverAge18":false,"$type":"app.bsky.actor.defs#declaredAgePref"}`
	)
	s, account := endpointTestServer(t)
	auth := sessionHeader(t, s, account.Did)
	for _, tc := range []struct{ stored, want string }{
		{``, ``},
		{`null`, ``},
		{`{}`, ``},
		{`{"preferences":{}}`, ``},
		{`{"preferences":null}`, ``},
		{`{"preferences":[null,1,"x",[],{"a":1},{"$type":5},{"$type":"com.example.pref"},` + invalid + `,` + dotted + `]}`, invalid + `,` + dotted},
		{`{"preferences":[` + details + `,` + invalid + `]}`, details + `,` + invalid + `,` + adult},
		{`{"preferences":[` + adult + `]}`, ``},
		{`{"preferences":[{"$type":"app.bsky.actor.defs#personalDetailsPref","birthDate":"long ago"}]}`,
			`{"$type":"app.bsky.actor.defs#personalDetailsPref","birthDate":"long ago"},` + unknown},
	} {
		storePreferences(t, s, account.Did, tc.stored)
		w := serve(s, "GET", get, "", auth)
		if want := `{"preferences":[` + tc.want + `]}`; w.Code != 200 || w.Body.String() != want {
			t.Errorf("stored %s\ngot  %d %s\nwant 200 %s", tc.stored, w.Code, w.Body, want)
		}
	}

	storePreferences(t, s, account.Did, `{"preferences":[`+details+`,`+invalid+`]}`)
	r := httptest.NewRequest("GET", get, nil)
	setProxyTestOAuth(t, s, r, account.Did, "rpc:app.bsky.actor.getPreferences?aud="+testPreferencesAudience)
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	if want := `{"preferences":[` + invalid + `,` + adult + `]}`; w.Body.String() != want {
		t.Errorf("an OAuth client got %s\nwant %s", w.Body, want)
	}
}

func TestAgeAt(t *testing.T) {
	now := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)
	for birthDate, want := range map[string]int{
		"2008-12-17T00:00:00.000Z":  18,
		"2008-12-18T00:00:00.000Z":  17,
		"2009-01-01":                17,
		"2008-12-17T23:00:00-05:00": 17, // the 18th in UTC
	} {
		if got, ok := ageAt(birthDate, now); !ok || got != want {
			t.Errorf("%s: %d %v, want %d", birthDate, got, ok, want)
		}
	}
}

// A client that names another AppView gets that AppView's preferences.
func TestGetPreferencesFromAnotherAppView(t *testing.T) {
	type request struct{ path, aud, lxm string }
	seen := make(chan request, 1)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims := jwt.MapClaims{}
		_, _, _ = new(jwt.Parser).ParseUnverified(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), claims)
		aud, _ := claims["aud"].(string)
		lxm, _ := claims["lxm"].(string)
		seen <- request{r.URL.Path, aud, lxm}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"preferences":[{"$type":"theirs"}]}`)
	}))
	t.Cleanup(upstream.Close)
	s, account := endpointTestServer(t)
	s.proxyHTTPClient = proxyTestHTTPClient(t, upstream)
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc("did:web:other.test", &identity.DidDoc{
		Id: "did:web:other.test", Service: []identity.DidDocService{{Id: "#bsky_appview", ServiceEndpoint: "https://203.0.113.10"}},
	}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(upstream.Client(), cache)
	auth := sessionHeader(t, s, account.Did)

	auth["atproto-proxy"] = "did:web:other.test#bsky_appview"
	w := serve(s, "GET", "/xrpc/app.bsky.actor.getPreferences", "", auth)
	if w.Code != 200 || w.Body.String() != `{"preferences":[{"$type":"theirs"}]}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if got, want := <-seen, (request{"/xrpc/app.bsky.actor.getPreferences", "did:web:other.test", "app.bsky.actor.getPreferences"}); got != want {
		t.Fatalf("upstream saw %+v, want %+v", got, want)
	}
	if w := serve(s, "POST", "/xrpc/app.bsky.actor.putPreferences", `{"preferences":[]}`, auth); w.Code != 403 {
		t.Fatalf("put for another AppView: %d %s", w.Code, w.Body)
	}

	// An OAuth session needs a grant for that AppView.
	r := httptest.NewRequest("GET", "/xrpc/app.bsky.actor.getPreferences", nil)
	r.Header.Set("atproto-proxy", auth["atproto-proxy"])
	setProxyTestOAuth(t, s, r, account.Did, "rpc:app.bsky.actor.getPreferences?aud="+testPreferencesAudience)
	w = httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	if w.Code != 403 || len(seen) != 0 {
		t.Fatalf("grant for our AppView only: %d %s", w.Code, w.Body)
	}
}

// A client that may not see the birth date keeps the stored one when it writes
// the rest. If the owner changes it at that moment, the client must not put the
// old one back.
func TestReplacePreferencesConcurrently(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			s := newTestServer(t)
			if backend == "postgres" {
				pg := postgresTestDB(t)
				if err := pg.AutoMigrate(&models.Actor{}, &models.Repo{}, &models.EventRecord{}); err != nil {
					t.Fatal(err)
				}
				s.db = db.NewDB(pg)
				s.evtman = s.newTestEvtman(t) // they are stored through it
			}
			did := s.createTestAccount(t, "race.pds.test").Did
			for i := range 100 {
				birthDate := fmt.Sprintf(`"birthDate":"2000-01-01T00:00:00.%03dZ"`, i)
				owner := parsePreferences([]byte(`{"preferences":[{"$type":"` + personalDetailsPref + `",` + birthDate + `}]}`))
				client := parsePreferences([]byte(`{"preferences":[{"$type":"app.bsky.actor.defs#adultContentPref","enabled":true}]}`))
				var wg sync.WaitGroup
				for _, put := range []struct {
					prefs []preference
					full  bool
				}{{owner, true}, {client, false}} {
					wg.Go(func() {
						if err := s.replacePreferences(t.Context(), did, put.prefs, put.full); err != nil {
							t.Error(err)
						}
					})
				}
				wg.Wait()
				if stored := string(mustRepoActor(t, s, did).Preferences); !strings.Contains(stored, birthDate) {
					t.Fatalf("round %d: %s lost: %s", i, birthDate, stored)
				}
			}
		})
	}
}
