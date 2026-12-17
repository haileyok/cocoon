package server

import (
	"encoding/base64"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

const testAdminPassword = "correct horse: battery staple"

// adminWorld is a server with every route, a taken-down account and a space.
type adminWorld struct {
	t     *testing.T
	s     *Server
	did   string
	space string
	now   time.Time
	hosts int
}

func newAdminWorld(t *testing.T) *adminWorld {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	s.echo = echo.New()
	s.echo.Validator = newTestValidator()
	s.addRoutes()
	s.config.AdminPassword = testAdminPassword
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	w := &adminWorld{t: t, s: s, now: time.Now()}
	s.limitClock = func() time.Time { return w.now }
	account := s.createTestAccount(t, "alice.pds.test")
	w.did = account.Did
	// describeRepo reads the account's own document. Nothing else is looked up.
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc(w.did, &identity.DidDoc{Id: w.did}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	w.space = "at:space/" + w.did + "/com.example.group/one"
	if _, _, err := s.initializeGenesisRepo(t.Context(), account.Did, account.SigningKey); err != nil {
		t.Fatal(err)
	}
	rkey, post := "self", MarshalableMap{"$type": "app.bsky.feed.post", "text": "hi", "createdAt": "2026-01-01T00:00:00Z"}
	if _, err := s.repoman.applyWrites(t.Context(), mustRepoActor(t, s, w.did).Repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &rkey, Record: &post}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", w.did).Update("takedown_ref", "test").Error; err != nil {
		t.Fatal(err)
	}
	return w
}

// freshHost is an address nothing was sent from yet.
func (w *adminWorld) freshHost() string {
	w.hosts++
	return fmt.Sprintf("198.51.%d.%d", 100+w.hosts/250, 1+w.hosts%250)
}

// send makes a request from the address ip, with a password if login is not "".
func (w *adminWorld) send(method, target, body, ip, name, password string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.RemoteAddr = "[" + ip + "]:1234"
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
	}
	if name != "" {
		r.SetBasicAuth(name, password)
	}
	rec := httptest.NewRecorder()
	w.s.echo.ServeHTTP(rec, r)
	return rec
}

const adminInvitePath = "/xrpc/com.atproto.server.createInviteCode"

func (w *adminWorld) login(ip, password string) *httptest.ResponseRecorder {
	return w.send("POST", adminInvitePath, `{"useCount":1}`, ip, "admin", password)
}

// guess sends n wrong passwords from ip, all of which have to be looked at.
func (w *adminWorld) guess(ip string, n int) {
	w.t.Helper()
	for i := range n {
		if res := w.login(ip, "wrong "+strconv.Itoa(i)); res.Code != 401 {
			w.t.Fatalf("guess %d from %s: %d %s", i+1, ip, res.Code, res.Body)
		}
	}
}

// block uses up what ip may guess in five minutes.
func (w *adminWorld) block(ip string) {
	w.t.Helper()
	w.guess(ip, adminGuessLimits[0].limit)
}

func (w *adminWorld) wantBlocked(what string, res *httptest.ResponseRecorder) {
	w.t.Helper()
	if res.Code != 429 || !strings.Contains(res.Body.String(), `"RateLimitExceeded"`) || res.Header().Get("Retry-After") == "" {
		w.t.Errorf("%s: %d %s, Retry-After %q; want 429 RateLimitExceeded", what, res.Code, res.Body, res.Header().Get("Retry-After"))
	}
}

func TestAdminGuessLimit(t *testing.T) {
	short, day := adminGuessLimits[0], adminGuessLimits[1]

	t.Run("refuses an address that guessed too often, even with the password", func(t *testing.T) {
		w := newAdminWorld(t)
		ip := w.freshHost()
		w.block(ip)
		res := w.login(ip, testAdminPassword)
		w.wantBlocked("the right password", res)
		w.wantBlocked("another guess", w.login(ip, "wrong"))
		h := res.Header()
		if got, want := h.Get("RateLimit-Limit")+" "+h.Get("RateLimit-Remaining")+" "+h.Get("RateLimit-Policy"), "30 0 30;w=300"; got != want {
			t.Errorf("RateLimit headers %q, want %q", got, want)
		}
		if res := w.login(w.freshHost(), testAdminPassword); res.Code != 200 {
			t.Errorf("another address is locked out too: %d %s", res.Code, res.Body)
		}
		// What was refused while over the limit doesn't prolong it.
		w.now = w.now.Add(short.window)
		if res := w.login(ip, testAdminPassword); res.Code != 200 {
			t.Errorf("after %s: %d %s", short.window, res.Code, res.Body)
		}
	})

	t.Run("allows fewer in a day than in its five-minute windows", func(t *testing.T) {
		w := newAdminWorld(t)
		ip, start := w.freshHost(), w.now
		for range day.limit / short.limit {
			w.block(ip)
			w.now = w.now.Add(short.window)
		}
		w.wantBlocked("the day's limit", w.login(ip, testAdminPassword))
		w.now = start.Add(day.window)
		if res := w.login(ip, testAdminPassword); res.Code != 200 {
			t.Errorf("a day later: %d %s", res.Code, res.Body)
		}
	})

	t.Run("never counts the right password", func(t *testing.T) {
		w := newAdminWorld(t)
		ip := w.freshHost()
		w.guess(ip, short.limit-1)
		for i := range 3 * short.limit {
			res := w.login(ip, testAdminPassword)
			if res.Code != 200 || res.Header().Get("RateLimit-Limit") != "" {
				t.Fatalf("login %d: %d %s, RateLimit-Limit %q", i+1, res.Code, res.Body, res.Header().Get("RateLimit-Limit"))
			}
		}
		w.guess(ip, 1)
		w.wantBlocked("after one more guess", w.login(ip, testAdminPassword))
	})

	t.Run("counts a right password with another name", func(t *testing.T) {
		w := newAdminWorld(t)
		ip := w.freshHost()
		for range short.limit {
			if res := w.send("POST", adminInvitePath, `{"useCount":1}`, ip, "root", testAdminPassword); res.Code != 401 {
				t.Fatalf("%d %s", res.Code, res.Body)
			}
		}
		w.wantBlocked("the admin", w.login(ip, testAdminPassword))
	})

	t.Run("doesn't count or refuse what is no guess", func(t *testing.T) {
		w := newAdminWorld(t)
		headers := []string{"", "Basic", "Basic !!!", "Basic " + base64.StdEncoding.EncodeToString([]byte("admin")),
			"Basic " + base64.StdEncoding.EncodeToString([]byte("admin:")), "Bearer abc", "DPoP abc", "Token abc"}
		ip := w.freshHost()
		ask := func(header string) int {
			r := httptest.NewRequest("POST", adminInvitePath, strings.NewReader(`{"useCount":1}`))
			r.RemoteAddr = ip + ":1234"
			r.Header.Set("Content-Type", "application/json")
			if header != "" {
				r.Header.Set("Authorization", header)
			}
			rec := httptest.NewRecorder()
			w.s.echo.ServeHTTP(rec, r)
			return rec.Code
		}
		for range short.limit {
			for _, header := range headers {
				if code := ask(header); code != 401 {
					t.Fatalf("%q: %d, want 401", header, code)
				}
			}
		}
		if res := w.login(ip, testAdminPassword); res.Code != 200 {
			t.Fatalf("the admin was locked out by requests without a password: %d", res.Code)
		}
		w.block(ip)
		for _, header := range headers {
			if code := ask(header); code != 401 {
				t.Errorf("%q over the limit: %d, want 401", header, code)
			}
		}
	})

	t.Run("counts an IPv6 client by its network", func(t *testing.T) {
		w := newAdminWorld(t)
		for i := range short.limit {
			w.guess(fmt.Sprintf("2001:db8:1:1::%x", i+1), 1)
		}
		w.wantBlocked("the same /64", w.login("2001:db8:1:1:ffff::1", testAdminPassword))
		if res := w.login("2001:db8:1:2::1", testAdminPassword); res.Code != 200 {
			t.Errorf("the next /64: %d %s", res.Code, res.Body)
		}
		// Nor can a /48 guess from each of its networks in turn.
		for i := range siteLimitFactor - 1 {
			w.block(fmt.Sprintf("2001:db8:1:1%x::1", i))
		}
		w.wantBlocked("the same /48", w.login("2001:db8:1:2::1", testAdminPassword))
		if res := w.login("2001:db8:2::1", testAdminPassword); res.Code != 200 {
			t.Errorf("another /48: %d %s", res.Code, res.Body)
		}
	})

	// Guesses sent at once must not all be looked at because none was counted
	// yet. Straight to adminLogin, as requests are too slow to meet there.
	t.Run("counts guesses that arrive together", func(t *testing.T) {
		w := newAdminWorld(t)
		for range 100 {
			ip := w.freshHost()
			logins := make([]adminLogin, 4*short.limit)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range logins {
				r := httptest.NewRequest("GET", "/", nil)
				r.RemoteAddr = ip + ":1234"
				r.SetBasicAuth("admin", "wrong")
				e := w.s.echo.NewContext(r, httptest.NewRecorder())
				wg.Go(func() {
					<-start
					logins[i] = w.s.adminLogin(e)
				})
			}
			close(start)
			wg.Wait()
			count := map[adminLogin]int{}
			for _, l := range logins {
				count[l]++
			}
			if count[adminRefused] != short.limit || count[adminBlocked] != len(logins)-short.limit {
				t.Fatalf("compared %d of %d guesses, want %d", count[adminRefused], len(logins), short.limit)
			}
		}
	})
}

// adminRoute is a registered route with a request for it that gets as far as
// the credentials.
type adminRoute struct{ method, nsid, target, body string }

// routes is every route of the server.
func (w *adminWorld) routes() []adminRoute {
	var out []adminRoute
	for _, r := range w.s.echo.Routes() {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			continue
		}
		nsid, isMethod := strings.CutPrefix(r.Path, "/xrpc/")
		target := strings.ReplaceAll(r.Path, "*", "com.example.other")
		if m := lexicon.MethodFor(nsid); isMethod && m != nil {
			if m.Subscription || m.Procedure != (r.Method == http.MethodPost) {
				continue
			}
			target += "?" + w.params(m).Encode()
		}
		body := ""
		if r.Method == http.MethodPost {
			body = "{}"
		}
		out = append(out, adminRoute{r.Method, nsid, target, body})
	}
	return out
}

// params are the parameters of m that name something, about alice.
func (w *adminWorld) params(m *lexicon.Method) url.Values {
	q := url.Values{}
	for name, value := range map[string]string{
		"did": w.did, "dids": w.did, "repo": w.did, "space": w.space, "identifier": w.did, "actor": w.did, "actors": w.did, "handle": "alice.pds.test",
		"collection": "app.bsky.feed.post", "rkey": "self", "nsid": "app.bsky.feed.post", "aud": "did:web:app.test", "lxm": "com.example.method",
		"cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku", "cids": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
		"feed": "at://" + w.did + "/app.bsky.feed.generator/one", "uri": "at://" + w.did + "/app.bsky.feed.post/one", "q": "x",
		"hostname": "pds.test",
	} {
		if m.HasParam(name) && (name != "uri" || !m.HasParam("did")) && (name != "cid" || !m.HasParam("rkey")) {
			q.Set(name, value)
		}
	}
	return q
}

// takesAdmin reports whether a route looks at the admin password: whether the
// right one gets another answer than a wrong one.
func (w *adminWorld) takesAdmin(r adminRoute) bool {
	answer := func(password string) (string, string) {
		res := w.send(r.method, r.target, r.body, w.freshHost(), "admin", password)
		return strconv.Itoa(res.Code), res.Body.String()
	}
	status, body := answer(testAdminPassword)
	wrongStatus, wrongBody := answer("wrong")
	if _, again := answer("wrong"); again != wrongBody {
		return status != wrongStatus // a new key, say, each time
	}
	return status != wrongStatus || body != wrongBody
}

// Every registered route is tried, so one that is added later can't take the
// password without the limit.
func TestAdminGuessLimitOnEveryRoute(t *testing.T) {
	w := newAdminWorld(t)
	walk := func(t *testing.T) map[string]bool {
		takes := map[string]bool{}
		for _, r := range w.routes() {
			blocked := w.freshHost()
			w.block(blocked)
			res := w.send(r.method, r.target, r.body, blocked, "admin", testAdminPassword)
			if strings.Contains(res.Body.String(), " params: ") {
				t.Errorf("%s was refused for its parameters, so it shows nothing: %s", r.target, res.Body)
			}
			if !w.takesAdmin(r) {
				if res.Code == 429 {
					t.Errorf("%s doesn't take the admin password, but refuses the address: %s", r.target, res.Body)
				}
				continue
			}
			takes[r.nsid] = true
			w.wantBlocked(r.nsid+" over the limit", res)

			// A wrong password here counts for all of them.
			ip := w.freshHost()
			w.guess(ip, adminGuessLimits[0].limit-1)
			w.send(r.method, r.target, r.body, ip, "admin", "wrong")
			w.wantBlocked("a guess at "+r.nsid, w.login(ip, testAdminPassword))
		}
		t.Logf("%d routes take the admin password: %v", len(takes), slices.Sorted(maps.Keys(takes)))
		return takes
	}
	always := append([]string{
		"com.atproto.server.createInviteCode", "com.atproto.server.createInviteCodes",
		"com.atproto.sync.getRepo", "com.atproto.sync.getLatestCommit", "com.atproto.sync.getRecord", "com.atproto.sync.getBlocks",
		"com.atproto.sync.listBlobs", "com.atproto.sync.getBlob",
	}, spaceAdminReads...)
	for _, r := range w.routes() {
		if strings.HasPrefix(r.nsid, "com.atproto.admin.") {
			always = append(always, r.nsid)
		}
	}
	takendownOnly := []string{"com.atproto.repo.describeRepo", "com.atproto.repo.listRecords", "com.atproto.repo.getRecord"}
	check := func(t *testing.T, takes map[string]bool, want []string) {
		for _, nsid := range want {
			if !takes[nsid] {
				t.Errorf("%s doesn't seem to take the admin password, so it wasn't tested", nsid)
			}
		}
	}

	t.Run("about a taken-down account", func(t *testing.T) {
		check(t, walk(t), append(takendownOnly, always...))
	})
	t.Run("about a deactivated account", func(t *testing.T) {
		if err := w.s.db.Client().Model(&models.Repo{}).Where("did = ?", w.did).Updates(map[string]any{"takedown_ref": nil, "deactivated": true}).Error; err != nil {
			t.Fatal(err)
		}
		check(t, walk(t), always)
	})
}

// adminLogin is the only code that may read a name and password from a request
// or know the admin's. Anything else would guess without being counted.
func TestAdminPasswordHasOneReader(t *testing.T) {
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, f.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			owner, _ := sel.X.(*ast.SelectorExpr)
			if sel.Sel.Name == "BasicAuth" || sel.Sel.Name == "AdminPassword" && owner != nil && owner.Sel.Name == "config" {
				if found++; f.Name() != "admin_login.go" {
					t.Errorf("%s uses %s: call requireAdmin or adminLogin instead", fset.Position(n.Pos()), sel.Sel.Name)
				}
			}
			return true
		})
	}
	if found < 2 {
		t.Errorf("found %d uses, so this test looks for the wrong thing", found)
	}
}
