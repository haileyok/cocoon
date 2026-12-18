package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/internal/totp"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth"
	"github.com/haileyok/cocoon/plc"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/prometheus/client_golang/prometheus"
)

// The statement inventory: every route, driven through the full middleware
// chain of a server built by New, with each statement it sends to the
// database recorded. TestSQLInventory holds each route to a budget.
//
// To see the statements, write them as JSON:
//
//	COCOON_SQL_INVENTORY=out.json go test ./server -run TestSQLInventory
//
// COCOON_SQL_INVENTORY_SCALE multiplies the seeded data, which shows the
// routes whose statement count grows with it. COCOON_SQL_INVENTORY_POSTGRES
// names an empty Postgres database to use instead of SQLite.

// inventoryCall is one request to measure.
type inventoryCall struct {
	method  string
	path    string // with query
	headers map[string]string
	cookie  *http.Cookie
	body    any // []byte, string, url.Values (a form) or anything to send as JSON
	want    int // expected status; 0 means 200
	// run replaces the request, for what is not plain HTTP.
	run func() int
}

// inventoryCase measures one route. setup prepares what the request needs,
// unmeasured.
type inventoryCase struct {
	name  string // route, plus a note when a route has several cases
	setup func(iv *inventory) inventoryCall
}

type inventory struct {
	t     *testing.T
	scale int
	net   *spaceNet
	p     *spacePDS
	s     *Server
	rec   *sqlRecorder

	alice, bob, carol *actor // alice and carol use sessions, bob OAuth
	cookie            *http.Cookie
	space             string // alice's space, with bob and carol as members
	syncer            *mockService
	posts             []string // alice's post rkeys, oldest first
	blobs             []map[string]any
	device            string // of the browser that authorizes OAuth requests
	n                 int
}

// plcStub is a PLC directory over the test network's DID documents: it
// stores operations and publishes the documents they describe.
type plcStub struct {
	dir *didDirectory
	mu  sync.Mutex
	ops map[string][]json.RawMessage
}

func (d *plcStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	did, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.Method == http.MethodPost {
		raw, _ := io.ReadAll(r.Body)
		var op plc.Operation
		if err := json.Unmarshal(raw, &op); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		d.ops[did] = append(d.ops[did], raw)
		doc := &identity.DidDoc{Context: []string{"https://www.w3.org/ns/did/v1"}, Id: did, AlsoKnownAs: op.AlsoKnownAs}
		for name, key := range op.VerificationMethods {
			doc.VerificationMethods = append(doc.VerificationMethods, identity.DidDocVerificationMethod{
				Id: did + "#" + name, Type: "Multikey", Controller: did, PublicKeyMultibase: strings.TrimPrefix(key, "did:key:"),
			})
		}
		for name, svc := range op.Services {
			doc.Service = append(doc.Service, identity.DidDocService{Id: "#" + name, Type: svc.Type, ServiceEndpoint: svc.Endpoint})
		}
		d.dir.put(doc)
		return
	}
	var body any
	switch ops := d.ops[did]; {
	case rest == "" && d.dir.get(did) != nil:
		body = d.dir.get(did)
	case rest == "log/audit" && len(ops) > 0:
		log := make([]any, len(ops))
		for i, op := range ops {
			log[i] = map[string]any{"did": did, "operation": op, "cid": cbor.ComputeCID(cbor.CodecDagCBOR, op).String()}
		}
		body = log
	case rest == "data" && len(ops) > 0:
		var op plc.Operation
		_ = json.Unmarshal(ops[len(ops)-1], &op)
		body = identity.DidData{Did: did, VerificationMethods: op.VerificationMethods, RotationKeys: op.RotationKeys, AlsoKnownAs: op.AlsoKnownAs, Services: op.Services}
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

// upstreamStub answers every proxied request, as a feed generator's record
// for getFeed's lookup.
type upstreamStub struct{}

func (upstreamStub) RoundTrip(r *http.Request) (*http.Response, error) {
	body := `{"uri":"at://x","value":{"$type":"app.bsky.feed.generator","did":"did:web:feed.example.com"}}`
	return &http.Response{StatusCode: 200, Request: r, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

const (
	inventoryHandleDomain = ".pds.test"
	inventoryAppView      = "did:web:appview.example.com#bsky_appview"
)

// newInventory builds a server with New, with its own PLC directory, records
// its database and seeds it.
func newInventory(t *testing.T, scale int) *inventory {
	t.Helper()
	iv := &inventory{t: t, scale: scale, net: newSpaceNet(t), device: oauth.GenerateDeviceId()}
	plcSrv := httptest.NewServer(&plcStub{dir: iv.net.dir, ops: map[string][]json.RawMessage{}})
	t.Cleanup(plcSrv.Close)

	dir := t.TempDir()
	t.Chdir(dir)
	rotation, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.FromRaw(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = key.Set(jwk.KeyIDKey, "test")
	keyJSON, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"rotation.key": rotation.Bytes(), "jwk.key": keyJSON} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// New registers Echo's Prometheus collectors, which panic if registered twice.
	registerer := prometheus.DefaultRegisterer
	prometheus.DefaultRegisterer = prometheus.NewRegistry()
	t.Cleanup(func() { prometheus.DefaultRegisterer = registerer })

	p := &spacePDS{net: iv.net, srv: httptest.NewUnstartedServer(nil)}
	host := p.srv.Listener.Addr().String()
	p.url = "http://" + host
	dbPath := filepath.Join(dir, "inventory.db")
	args := &Args{
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		Addr:             "127.0.0.1:0",
		DbName:           dbPath,
		Version:          "inventory",
		Did:              "did:web:" + strings.ReplaceAll(host, ":", "%3A"),
		Hostname:         host,
		HandleDomains:    []string{inventoryHandleDomain},
		RotationKeyPath:  "rotation.key",
		JwkPath:          "jwk.key",
		ContactEmail:     "admin@pds.test",
		AdminPassword:    "admin-test-password",
		SessionSecret:    "inventory-cookie-signing-key-32b",
		SessionCookieKey: "session",
		PlcURL:           plcSrv.URL,
	}
	dsn := sqliteDSN(dbPath, false)
	if pg := os.Getenv("COCOON_SQL_INVENTORY_POSTGRES"); pg != "" {
		args.DbType, args.DatabaseURL, dsn = "postgres", pg, pg
	}
	s, err := New(args)
	if err != nil {
		t.Fatal(err)
	}
	iv.rec = recordSQL(t, s.db.Client(), dsn)
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.migratePublicBlobIndexes(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The test network's parties listen on loopback.
	s.http, s.spaceHTTP = iv.net.http, iv.net.http
	s.proxyHTTPClient = &http.Client{Transport: upstreamStub{}}
	s.passport = identity.NewPassport(iv.net.http, identity.NewMemCache(10_000), identity.WithPlcURL(plcSrv.URL))
	s.addRoutes()
	p.s, iv.p, iv.s = s, p, s
	iv.net.pdses = append(iv.net.pdses, p)
	p.srv.Config.Handler = s.echo
	p.srv.Start()
	t.Cleanup(p.srv.Close)
	t.Cleanup(s.stopSpaceWorkers)

	appView := didDocFor(strings.TrimSuffix(inventoryAppView, "#bsky_appview"), rotation, "")
	appView.Service = []identity.DidDocService{{Id: "#bsky_appview", Type: "BskyAppView", ServiceEndpoint: "https://appview.example.com"}}
	iv.net.dir.put(appView)
	iv.seed()
	return iv
}

// send runs a request against the server in process and returns the response.
func (iv *inventory) send(c inventoryCall) *httptest.ResponseRecorder {
	iv.t.Helper()
	var body io.Reader
	ctype := ""
	switch b := c.body.(type) {
	case nil:
	case []byte:
		body = bytes.NewReader(b)
	case string:
		body = strings.NewReader(b)
	case url.Values:
		body, ctype = strings.NewReader(b.Encode()), "application/x-www-form-urlencoded"
	default:
		j, err := json.Marshal(b)
		if err != nil {
			iv.t.Fatal(err)
		}
		body, ctype = bytes.NewReader(j), "application/json"
	}
	r := httptest.NewRequest(c.method, c.path, body)
	// Each request comes from its own address, so per-IP limits stay out of
	// the way.
	iv.n++
	r.RemoteAddr = fmt.Sprintf("192.0.%d.%d:1234", iv.n/250%250, iv.n%250+1)
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	for k, v := range c.headers {
		if k == "Host" {
			r.Host = v
			continue
		}
		r.Header.Set(k, v)
	}
	if c.cookie != nil {
		r.AddCookie(c.cookie)
		r.Header.Set("Origin", "http://"+r.Host)
	}
	if strings.HasPrefix(c.path, "/oauth/authorize") {
		// The browser that opens a request has to be the one that accepts it.
		r.AddCookie(&http.Cookie{Name: oauthDeviceCookie, Value: iv.device})
	}
	w := httptest.NewRecorder()
	iv.s.echo.ServeHTTP(w, r)
	return w
}

// must sends a setup request and returns its JSON response.
func (iv *inventory) must(c inventoryCall) map[string]any {
	iv.t.Helper()
	w := iv.send(c)
	if w.Code/100 > 3 {
		iv.t.Fatalf("setup %s %s: %d %s", c.method, c.path, w.Code, w.Body)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

func xrpcGet(a *actor, nsid string, kv ...string) inventoryCall {
	q := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		q.Add(kv[i], kv[i+1])
	}
	path := "/xrpc/" + nsid
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return withAuth(a, inventoryCall{method: "GET", path: path})
}

func xrpcPost(a *actor, nsid string, body any) inventoryCall {
	return withAuth(a, inventoryCall{method: "POST", path: "/xrpc/" + nsid, body: body})
}

// withAuth adds the actor's credentials: a DPoP-bound OAuth token if it has
// one, else its session token.
func withAuth(a *actor, c inventoryCall) inventoryCall {
	if a == nil {
		return c
	}
	c.headers = a.auth()
	if a.oauth != nil {
		path, _, _ := strings.Cut(c.path, "?")
		a.oauth.nonce = a.pds.s.oauthProvider.NextNonce()
		proof := a.oauth.proof(a.pds.net.t, c.method, "https://"+a.pds.s.config.Hostname+path)
		c.headers = map[string]string{"Authorization": "DPoP " + a.oauth.token, "DPoP": proof}
	}
	return c
}

const inventoryPassword = "hunter2-hunter2"

// account creates an account through createAccount.
func (iv *inventory) account(name string) *actor {
	t := iv.t
	t.Helper()
	res := iv.must(xrpcPost(nil, "com.atproto.server.createAccount", map[string]any{
		"email": name + "@example.com", "handle": name + inventoryHandleDomain, "password": inventoryPassword,
	}))
	did, _ := res["did"].(string)
	repo, err := iv.s.getRepoActorByDid(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	a := &actor{name: name, did: did, pds: iv.p}
	a.access, _ = res["accessJwt"].(string)
	if a.key, err = atcrypto.ParsePrivateK256(repo.SigningKey); err != nil {
		t.Fatal(err)
	}
	if a.kem, err = atcrypto.ParsePrivateP256(repo.KemKey); err != nil {
		t.Fatal(err)
	}
	return a
}

// fresh creates an account with a small repo, for a request that destroys it.
func (iv *inventory) fresh(name string) *actor {
	a := iv.account(name)
	iv.writes(a, 0, 20*iv.scale)
	return a
}

// exec changes the database directly, for state no request can reach.
func (iv *inventory) exec(q string, args ...any) {
	iv.t.Helper()
	if err := iv.s.db.Exec(iv.t.Context(), q, nil, args...).Error; err != nil {
		iv.t.Fatal(err)
	}
}

// scan reads one value from the database.
func (iv *inventory) scan(dest any, q string, args ...any) {
	iv.t.Helper()
	if err := iv.s.db.Raw(iv.t.Context(), q, nil, args...).Scan(dest).Error; err != nil {
		iv.t.Fatal(err)
	}
}

// inventoryRkey is the i-th record key, which has to be a TID for a post.
func inventoryRkey(i int) string {
	return "3kaaaaa" + strings.Map(func(d rune) rune { return d - '0' + 'a' }, fmt.Sprintf("%06d", i))
}

// writes creates n posts, with one like for every two.
func (iv *inventory) writes(a *actor, from, n int) {
	var ops []map[string]any
	flush := func() {
		if len(ops) > 0 {
			iv.must(xrpcPost(a, "com.atproto.repo.applyWrites", map[string]any{"repo": a.did, "writes": ops}))
			ops = nil
		}
	}
	create := func(coll, rkey string, value map[string]any) {
		ops = append(ops, map[string]any{"$type": "com.atproto.repo.applyWrites#create", "collection": coll, "rkey": rkey, "value": value})
		if len(ops) == 200 {
			flush()
		}
	}
	for i := from; i < from+n; i++ {
		value := inventoryPost(i)
		if i < len(iv.blobs) && a == iv.alice {
			value["embed"] = map[string]any{"$type": "app.bsky.embed.images", "images": []any{map[string]any{"alt": "", "image": iv.blobs[i]}}}
		}
		create("app.bsky.feed.post", inventoryRkey(i), value)
		if i%2 == 0 {
			create("app.bsky.feed.like", inventoryRkey(i), map[string]any{
				"$type": "app.bsky.feed.like", "createdAt": "2026-01-01T00:00:00Z",
				"subject": map[string]any{"uri": "at://" + a.did + "/app.bsky.feed.post/" + inventoryRkey(i), "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"},
			})
		}
	}
	flush()
}

func inventoryPost(i int) map[string]any {
	return map[string]any{"$type": "app.bsky.feed.post", "text": fmt.Sprintf("post number %d", i), "createdAt": "2026-01-01T00:00:00Z"}
}

func (iv *inventory) upload(a *actor, content string) map[string]any {
	c := xrpcPost(a, "com.atproto.repo.uploadBlob", []byte(content))
	c.headers["Content-Type"] = "image/png"
	blob, _ := iv.must(c)["blob"].(map[string]any)
	return blob
}

func (iv *inventory) seed() {
	t := iv.t
	iv.alice, iv.bob, iv.carol = iv.account("alice"), iv.account("bob"), iv.account("carol")
	for i := range 10 * iv.scale {
		iv.blobs = append(iv.blobs, iv.upload(iv.alice, fmt.Sprintf("blob %d", i)))
	}
	iv.writes(iv.alice, 0, 60*iv.scale)
	for i := range 60 * iv.scale {
		iv.posts = append(iv.posts, inventoryRkey(i))
	}
	iv.writes(iv.bob, 0, 10)
	iv.bob.oauth = iv.p.newOAuthSession(iv.bob, "atproto transition:generic space:*?authority=*&skey=*&collection=*&action=read&action=create&action=update&action=delete&manage=create&manage=update&manage=delete")
	iv.cookie = iv.signin("alice")

	iv.space = createSpace(t, iv.alice, spaceOpts{skey: "inventory", members: []*actor{iv.bob, iv.carol}})
	iv.syncer = iv.net.newMockService("atproto_space_syncer", func(_ *http.Request, c mockCall) (int, any) {
		return 200, map[string]any{"challenge": c.body["challenge"]}
	})
	credentialWithNotify(t, iv.carol, iv.p, iv.space, &notifyReg{endpoint: iv.syncer.url, token: "t1"})
	for _, a := range []*actor{iv.alice, iv.carol} {
		iv.spaceWrites(a, iv.space, 20*iv.scale)
	}
	iv.settle()
}

// spaceWrites creates n records in a's repo of a space, two of them with a
// blob.
func (iv *inventory) spaceWrites(a *actor, sp string, n int) {
	iv.t.Helper()
	var ops []map[string]any
	for i := range n {
		rec := testRecord(testCollection, fmt.Sprintf("space record %d", i))
		if i < 2 {
			rec["image"] = iv.upload(a, fmt.Sprintf("space blob %s %d", a.did, i))
		}
		ops = append(ops, map[string]any{"$type": "com.atproto.space.applyWrites#create", "collection": testCollection, "rkey": inventoryRkey(i), "value": rec})
	}
	iv.must(xrpcPost(a, "com.atproto.space.applyWrites", map[string]any{"space": sp, "repo": a.did, "writes": ops}))
}

// settle waits for background work a request started.
func (iv *inventory) settle() {
	iv.net.waitSpaceJobs()
	for range 3 {
		time.Sleep(time.Millisecond)
		iv.net.waitSpaceJobs()
	}
}

func (iv *inventory) sessionCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == "session" {
			return c
		}
	}
	iv.t.Fatalf("no session cookie: %d %s", w.Code, w.Body)
	return nil
}

// signin signs an account in to the web pages.
func (iv *inventory) signin(name string) *http.Cookie {
	iv.t.Helper()
	return iv.sessionCookie(iv.send(signinCall(name, nil)))
}

func signinCall(name string, cookie *http.Cookie) inventoryCall {
	return inventoryCall{method: "POST", path: "/account/signin", cookie: cookie, headers: map[string]string{"Origin": "http://example.com"},
		body: url.Values{"username": {name + inventoryHandleDomain}, "password": {inventoryPassword}}, want: 303}
}

// OAuth -------------------------------------------------------------------

const (
	inventoryClient   = "http://localhost?scope=atproto+transition%3Ageneric"
	inventoryRedirect = "http://127.0.0.1/"
)

// inventoryPkce returns the code verifier of the client with key, and its
// challenge, which can be used only once.
func inventoryPkce(key *ecdsa.PrivateKey) (verifier, challenge string) {
	s256 := func(b []byte) string {
		sum := sha256.Sum256(b)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	verifier = s256(key.X.Bytes())
	return verifier, s256([]byte(verifier))
}

func (iv *inventory) oauthCall(path string, key *ecdsa.PrivateKey, form url.Values) inventoryCall {
	form.Set("client_id", inventoryClient)
	proof := newTestDpopProofWithKey(iv.t, iv.s, "POST", "https://"+iv.s.config.Hostname+path, nil, key)
	return inventoryCall{method: "POST", path: path, body: form, headers: map[string]string{"DPoP": proof}}
}

func (iv *inventory) parCall(key *ecdsa.PrivateKey) inventoryCall {
	_, challenge := inventoryPkce(key)
	c := iv.oauthCall("/oauth/par", key, url.Values{
		"response_type": {"code"}, "redirect_uri": {inventoryRedirect}, "scope": {"atproto transition:generic"},
		"state": {"state"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	})
	c.want = 201
	return c
}

func (iv *inventory) authorizeGet(key *ecdsa.PrivateKey) (string, inventoryCall) {
	uri, _ := iv.must(iv.parCall(key))["request_uri"].(string)
	q := url.Values{"client_id": {inventoryClient}, "request_uri": {uri}}
	return uri, inventoryCall{method: "GET", path: "/oauth/authorize?" + q.Encode(), cookie: iv.cookie}
}

func (iv *inventory) authorizePost(key *ecdsa.PrivateKey, answer string) inventoryCall {
	uri, get := iv.authorizeGet(key)
	iv.must(get)
	return inventoryCall{method: "POST", path: "/oauth/authorize", cookie: iv.cookie, want: 303,
		body: url.Values{"did": {iv.alice.did}, "request_uri": {uri}, "accept_or_reject": {answer}}}
}

func (iv *inventory) exchange(key *ecdsa.PrivateKey) inventoryCall {
	verifier, _ := inventoryPkce(key)
	w := iv.send(iv.authorizePost(key, "accept"))
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		iv.t.Fatalf("authorize: %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	return iv.oauthCall("/oauth/token", key, url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
		"redirect_uri": {inventoryRedirect}, "code_verifier": {verifier},
	})
}

func inventoryKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// ---------------------------------------------------------------------------

func inventoryHTML(t *testing.T, body, field string) string {
	t.Helper()
	_, rest, ok := strings.Cut(body, `name="`+field+`" value="`)
	v, _, ok2 := strings.Cut(rest, `"`)
	if !ok || !ok2 {
		t.Fatalf("no %s field in:\n%s", field, body)
	}
	return html.UnescapeString(v)
}

func blobCID(blob map[string]any) string {
	ref, _ := blob["ref"].(map[string]any)
	s, _ := ref["$link"].(string)
	return s
}

// inventoryCases covers every route that can reach the database. They run in
// order on one server; those that change an account use one of their own.
func inventoryCases() []inventoryCase {
	get := func(name, path string) inventoryCase {
		return inventoryCase{name, func(*inventory) inventoryCall { return inventoryCall{method: "GET", path: path} }}
	}
	// read and authed are unauthenticated and authenticated queries about
	// alice.
	read := func(nsid string, kv func(iv *inventory) []string) inventoryCase {
		return inventoryCase{"GET /xrpc/" + nsid, func(iv *inventory) inventoryCall { return xrpcGet(nil, nsid, kv(iv)...) }}
	}
	authed := func(nsid string, kv func(iv *inventory) []string) inventoryCase {
		return inventoryCase{"GET /xrpc/" + nsid, func(iv *inventory) inventoryCall { return xrpcGet(iv.alice, nsid, kv(iv)...) }}
	}
	none := func(*inventory) []string { return nil }
	aliceDid := func(key string) func(*inventory) []string {
		return func(iv *inventory) []string { return []string{key, iv.alice.did} }
	}
	spaceParam := func(iv *inventory) []string { return []string{"space", iv.space} }
	spaceRepo := func(kv ...string) func(*inventory) []string {
		return func(iv *inventory) []string { return append([]string{"space", iv.space, "repo", iv.alice.did}, kv...) }
	}
	// credential is a space read with a space credential, as a syncer makes.
	credential := func(nsid string, kv ...string) inventoryCase {
		return inventoryCase{"GET /xrpc/" + nsid + " (credential)", func(iv *inventory) inventoryCall {
			c := credentialFor(iv.t, iv.carol, iv.p, iv.space)
			params := map[string]string{"space": iv.space}
			if nsid != "com.atproto.space.listWriters" {
				params["repo"] = iv.alice.did
			}
			for i := 0; i < len(kv); i += 2 {
				params[kv[i]] = kv[i+1]
			}
			return inventoryCall{run: func() int { return c.get(iv.t, iv.p, nsid, params).status }}
		}}
	}
	post := func(name, nsid string, setup func(iv *inventory) (*actor, any)) inventoryCase {
		return inventoryCase{"POST /xrpc/" + nsid + name, func(iv *inventory) inventoryCall {
			a, body := setup(iv)
			return xrpcPost(a, nsid, body)
		}}
	}
	record := func(a *actor, rkey string, value any) map[string]any {
		in := map[string]any{"repo": a.did, "collection": "app.bsky.feed.post", "record": value}
		if rkey != "" {
			in["rkey"] = rkey
		}
		return in
	}
	spaceRecord := func(iv *inventory, a *actor, rkey, text string) map[string]any {
		return map[string]any{"space": iv.space, "repo": a.did, "collection": testCollection, "rkey": rkey, "record": testRecord(testCollection, text)}
	}
	service := func(iv *inventory, a *actor, aud, nsid string) map[string]string {
		tok, err := mintServiceAuth(a.key, a.did, aud, nsid, time.Minute)
		if err != nil {
			iv.t.Fatal(err)
		}
		return map[string]string{"Authorization": "Bearer " + tok}
	}
	admin := map[string]string{"Authorization": "Basic YWRtaW46YWRtaW4tdGVzdC1wYXNzd29yZA=="}

	appview := func(nsid string, kv func(iv *inventory) []string) inventoryCase {
		return inventoryCase{"GET /xrpc/" + nsid, func(iv *inventory) inventoryCall {
			c := xrpcGet(iv.alice, nsid, kv(iv)...)
			c.headers["atproto-proxy"] = inventoryAppView
			return c
		}}
	}
	push := func(nsid string) inventoryCase {
		return inventoryCase{"POST /xrpc/" + nsid, func(iv *inventory) inventoryCall {
			c := xrpcPost(iv.alice, nsid, map[string]any{"serviceDid": strings.Split(inventoryAppView, "#")[0], "token": "t", "platform": "ios", "appId": "app"})
			c.headers["atproto-proxy"] = inventoryAppView
			return c
		}}
	}
	adminGet := func(nsid string, kv func(iv *inventory) []string) inventoryCase {
		return inventoryCase{"GET /xrpc/" + nsid, func(iv *inventory) inventoryCall {
			c := xrpcGet(nil, nsid, kv(iv)...)
			c.headers = admin
			return c
		}}
	}
	adminPost := func(nsid string, body func(iv *inventory) any) inventoryCase {
		return inventoryCase{"POST /xrpc/" + nsid, func(iv *inventory) inventoryCall {
			return inventoryCall{method: "POST", path: "/xrpc/" + nsid, headers: admin, body: body(iv)}
		}}
	}

	return []inventoryCase{
		get("GET /", "/"),
		get("GET /xrpc/_health", "/xrpc/_health"),
		get("GET /.well-known/did.json", "/.well-known/did.json"),
		{"GET /.well-known/atproto-did", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "GET", path: "/.well-known/atproto-did", headers: map[string]string{"Host": "alice" + inventoryHandleDomain}}
		}},
		get("GET /tls-check", "/tls-check?domain=alice"+inventoryHandleDomain),
		get("GET /.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource"),
		get("GET /.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server"),
		get("GET /robots.txt", "/robots.txt"),
		get("GET /oauth/jwks", "/oauth/jwks"),
		get("GET /xrpc/com.atproto.server.describeServer", "/xrpc/com.atproto.server.describeServer"),

		// public reads
		get("GET /xrpc/com.atproto.identity.resolveHandle", "/xrpc/com.atproto.identity.resolveHandle?handle=alice"+inventoryHandleDomain),
		read("com.atproto.repo.describeRepo", aliceDid("repo")),
		read("com.atproto.sync.listRepos", none),
		read("com.atproto.repo.listRecords", func(iv *inventory) []string {
			return []string{"repo", iv.alice.did, "collection", "app.bsky.feed.post", "limit", "50"}
		}),
		{"GET /xrpc/com.atproto.repo.listRecords (by handle)", func(iv *inventory) inventoryCall {
			return xrpcGet(nil, "com.atproto.repo.listRecords", "repo", "alice"+inventoryHandleDomain, "collection", "app.bsky.feed.post", "limit", "50")
		}},
		read("com.atproto.repo.getRecord", func(iv *inventory) []string {
			return []string{"repo", iv.alice.did, "collection", "app.bsky.feed.post", "rkey", iv.posts[3]}
		}),
		read("com.atproto.sync.getRecord", func(iv *inventory) []string {
			return []string{"did", iv.alice.did, "collection", "app.bsky.feed.post", "rkey", iv.posts[3]}
		}),
		read("com.atproto.sync.getBlocks", func(iv *inventory) []string {
			kv := []string{"did", iv.alice.did}
			var cids [][]byte
			iv.scan(&cids, "SELECT cid FROM blocks WHERE did = ? LIMIT ?", iv.alice.did, 10*iv.scale)
			for _, c := range cids {
				id, err := cbor.ParseCIDBytes(c)
				if err != nil {
					iv.t.Fatal(err)
				}
				kv = append(kv, "cids", id.String())
			}
			return kv
		}),
		read("com.atproto.sync.getHead", aliceDid("did")),
		read("com.atproto.sync.getCheckout", aliceDid("did")),
		read("com.atproto.sync.getLatestCommit", aliceDid("did")),
		read("com.atproto.sync.getRepoStatus", aliceDid("did")),
		read("com.atproto.sync.getRepo", aliceDid("did")),
		read("com.atproto.sync.listBlobs", aliceDid("did")),
		read("com.atproto.sync.getBlob", func(iv *inventory) []string {
			return []string{"did", iv.alice.did, "cid", blobCID(iv.blobs[0])}
		}),
		{"GET /xrpc/com.atproto.sync.subscribeRepos", func(iv *inventory) inventoryCall {
			var events, first int64
			iv.scan(&events, "SELECT COUNT(*) FROM event_records")
			iv.scan(&first, "SELECT MIN(seq) FROM event_records")
			return inventoryCall{run: func() int {
				u := "ws" + strings.TrimPrefix(iv.p.url, "http") + fmt.Sprintf("/xrpc/com.atproto.sync.subscribeRepos?cursor=%d", first-1)
				conn, _, err := websocket.DefaultDialer.Dial(u, nil)
				if err != nil {
					iv.t.Error(err)
					return 0
				}
				defer conn.Close()
				for range events {
					if _, _, err := conn.ReadMessage(); err != nil {
						iv.t.Error(err)
						return 0
					}
				}
				return 200
			}}
		}},

		// what each way of authenticating costs, on an endpoint that adds
		// nothing of its own
		authed("com.atproto.server.getSession", none),
		{"GET /xrpc/com.atproto.server.getSession (OAuth)", func(iv *inventory) inventoryCall {
			return xrpcGet(iv.bob, "com.atproto.server.getSession")
		}},
		authed("app.bsky.actor.getPreferences", none),
		authed("app.bsky.ageassurance.getState", none),
		authed("com.atproto.identity.getRecommendedDidCredentials", none),
		{"GET /xrpc/com.atproto.server.getServiceAuth", func(iv *inventory) inventoryCall {
			return xrpcGet(iv.alice, "com.atproto.server.getServiceAuth", "aud", "did:web:api.example.com", "lxm", "app.bsky.feed.getTimeline")
		}},
		authed("com.atproto.server.checkAccountStatus", none),
		authed("com.atproto.repo.listMissingBlobs", none),

		// proxied
		{"GET /xrpc/*", func(iv *inventory) inventoryCall {
			c := xrpcGet(iv.alice, "app.bsky.feed.getTimeline", "limit", "10")
			c.headers["atproto-proxy"] = inventoryAppView
			return c
		}},
		{"POST /xrpc/*", func(iv *inventory) inventoryCall {
			c := xrpcPost(iv.alice, "app.bsky.notification.updateSeen", map[string]any{"seenAt": "2026-01-01T00:00:00Z"})
			c.headers["atproto-proxy"] = inventoryAppView
			return c
		}},
		{"GET /xrpc/app.bsky.feed.getFeed", func(iv *inventory) inventoryCall {
			c := xrpcGet(iv.alice, "app.bsky.feed.getFeed", "feed", "at://"+iv.alice.did+"/app.bsky.feed.generator/x")
			c.headers["atproto-proxy"] = inventoryAppView
			return c
		}},

		appview("app.bsky.actor.getProfile", func(iv *inventory) []string { return []string{"actor", iv.alice.did} }),
		appview("app.bsky.actor.getProfiles", func(iv *inventory) []string { return []string{"actors", iv.alice.did} }),
		appview("app.bsky.feed.getActorLikes", func(iv *inventory) []string { return []string{"actor", iv.alice.did} }),
		appview("app.bsky.feed.getAuthorFeed", func(iv *inventory) []string { return []string{"actor", iv.alice.did} }),
		appview("app.bsky.feed.getPostThread", func(iv *inventory) []string {
			return []string{"uri", "at://" + iv.alice.did + "/app.bsky.feed.post/" + iv.posts[3]}
		}),
		appview("app.bsky.feed.getTimeline", none),
		appview("com.atproto.label.queryLabels", func(*inventory) []string { return []string{"uriPatterns", "*"} }),
		push("app.bsky.notification.registerPush"),
		push("app.bsky.notification.unregisterPush"),

		// record writes
		post("", "com.atproto.repo.createRecord", func(iv *inventory) (*actor, any) {
			return iv.alice, record(iv.alice, "", inventoryPost(1))
		}),
		post(" (OAuth)", "com.atproto.repo.createRecord", func(iv *inventory) (*actor, any) {
			return iv.bob, record(iv.bob, "", inventoryPost(1))
		}),
		post(" (with a blob)", "com.atproto.repo.createRecord", func(iv *inventory) (*actor, any) {
			v := inventoryPost(1)
			v["embed"] = map[string]any{"$type": "app.bsky.embed.images", "images": []any{map[string]any{"alt": "", "image": iv.upload(iv.alice, "fresh blob")}}}
			return iv.alice, record(iv.alice, "", v)
		}),
		post(" (create)", "com.atproto.repo.putRecord", func(iv *inventory) (*actor, any) {
			return iv.alice, record(iv.alice, inventoryRkey(900000), inventoryPost(1))
		}),
		post(" (update)", "com.atproto.repo.putRecord", func(iv *inventory) (*actor, any) {
			return iv.alice, record(iv.alice, inventoryRkey(900000), inventoryPost(2))
		}),
		post(" (no change)", "com.atproto.repo.putRecord", func(iv *inventory) (*actor, any) {
			return iv.alice, record(iv.alice, inventoryRkey(900000), inventoryPost(2))
		}),
		post("", "com.atproto.repo.deleteRecord", func(iv *inventory) (*actor, any) {
			return iv.alice, map[string]any{"repo": iv.alice.did, "collection": "app.bsky.feed.post", "rkey": inventoryRkey(900000)}
		}),
		post(" (with a blob)", "com.atproto.repo.deleteRecord", func(iv *inventory) (*actor, any) {
			v := inventoryPost(1)
			v["embed"] = map[string]any{"$type": "app.bsky.embed.images", "images": []any{map[string]any{"alt": "", "image": iv.upload(iv.alice, "only here")}}}
			iv.must(xrpcPost(iv.alice, "com.atproto.repo.putRecord", record(iv.alice, inventoryRkey(900001), v)))
			return iv.alice, map[string]any{"repo": iv.alice.did, "collection": "app.bsky.feed.post", "rkey": inventoryRkey(900001)}
		}),
		post(" (missing)", "com.atproto.repo.deleteRecord", func(iv *inventory) (*actor, any) {
			return iv.alice, map[string]any{"repo": iv.alice.did, "collection": "app.bsky.feed.post", "rkey": inventoryRkey(900000)}
		}),
		post("", "com.atproto.repo.applyWrites", func(iv *inventory) (*actor, any) {
			var ops []any
			for i := range 10 * iv.scale {
				ops = append(ops, map[string]any{"$type": "com.atproto.repo.applyWrites#create", "collection": "app.bsky.feed.post", "rkey": inventoryRkey(910000 + i), "value": inventoryPost(i)})
			}
			return iv.alice, map[string]any{"repo": iv.alice.did, "writes": ops}
		}),
		{"POST /xrpc/com.atproto.repo.uploadBlob", func(iv *inventory) inventoryCall {
			c := xrpcPost(iv.alice, "com.atproto.repo.uploadBlob", bytes.Repeat([]byte("0123456789abcdef"), 1<<12*iv.scale))
			c.headers["Content-Type"] = "image/png"
			return c
		}},
		{"POST /xrpc/com.atproto.repo.uploadBlob (again)", func(iv *inventory) inventoryCall {
			c := xrpcPost(iv.alice, "com.atproto.repo.uploadBlob", []byte("blob 1"))
			c.headers["Content-Type"] = "image/png"
			return c
		}},
		{"POST /xrpc/com.atproto.repo.importRepo", func(iv *inventory) inventoryCall {
			a := iv.fresh("importer")
			car := iv.send(xrpcGet(nil, "com.atproto.sync.getRepo", "did", a.did)).Body.Bytes()
			c := xrpcPost(a, "com.atproto.repo.importRepo", car)
			c.headers["Content-Type"] = "application/vnd.ipld.car"
			return c
		}},
		post("", "app.bsky.actor.putPreferences", func(iv *inventory) (*actor, any) {
			return iv.alice, map[string]any{"preferences": []any{map[string]any{"$type": "app.bsky.actor.defs#adultContentPref", "enabled": false}}}
		}),

		// spaces: reads
		authed("com.atproto.space.listSpaces", none),
		authed("com.atproto.space.getSpace", spaceParam),
		authed("com.atproto.memberspace.listMembers", spaceParam),
		authed("com.atproto.space.exportSpaceMeta", spaceParam),
		authed("com.atproto.space.getDelegationToken", spaceParam),
		authed("com.atproto.space.getRecord", spaceRepo("collection", testCollection, "rkey", inventoryRkey(3))),
		authed("com.atproto.space.listRecords", spaceRepo()),
		authed("com.atproto.space.listRepoOps", spaceRepo()),
		authed("com.atproto.space.getLatestCommit", spaceRepo()),
		authed("com.atproto.space.getRepo", spaceRepo()),
		authed("com.atproto.space.listBlobs", spaceRepo()),
		{"GET /xrpc/com.atproto.space.getBlob", func(iv *inventory) inventoryCall {
			b := iv.upload(iv.alice, "space blob "+iv.alice.did+" 0")
			return xrpcGet(iv.alice, "com.atproto.space.getBlob", "space", iv.space, "repo", iv.alice.did, "cid", blobCID(b))
		}},
		credential("com.atproto.space.getRecord", "collection", testCollection, "rkey", inventoryRkey(3)),
		credential("com.atproto.space.listRecords"),
		credential("com.atproto.space.listRepoOps"),
		credential("com.atproto.space.getRepo"),
		credential("com.atproto.space.listWriters"),

		// spaces: writes
		post("", "com.atproto.space.createRecord", func(iv *inventory) (*actor, any) {
			return iv.alice, spaceRecord(iv, iv.alice, "new", "hello")
		}),
		post(" (OAuth)", "com.atproto.space.createRecord", func(iv *inventory) (*actor, any) {
			return iv.bob, spaceRecord(iv, iv.bob, "new", "hello")
		}),
		post("", "com.atproto.space.putRecord", func(iv *inventory) (*actor, any) {
			return iv.alice, spaceRecord(iv, iv.alice, "new", "changed")
		}),
		post("", "com.atproto.space.deleteRecord", func(iv *inventory) (*actor, any) {
			return iv.alice, map[string]any{"space": iv.space, "repo": iv.alice.did, "collection": testCollection, "rkey": "new"}
		}),
		post("", "com.atproto.space.applyWrites", func(iv *inventory) (*actor, any) {
			var ops []any
			for i := range 10 * iv.scale {
				ops = append(ops, map[string]any{"$type": "com.atproto.space.applyWrites#create", "collection": testCollection, "rkey": inventoryRkey(910000 + i), "value": testRecord(testCollection, "x")})
			}
			return iv.alice, map[string]any{"space": iv.space, "repo": iv.alice.did, "writes": ops}
		}),
		post("", "com.atproto.space.createSpace", func(iv *inventory) (*actor, any) {
			return iv.alice, map[string]any{"spaceType": testSpaceType, "skey": "second", "policy": memberPolicy(nil)}
		}),
		post("", "com.atproto.space.updateSpace", func(iv *inventory) (*actor, any) {
			return iv.alice, map[string]any{"space": iv.ref("second"), "policy": memberPolicy(map[string]any{"public": true})}
		}),
		post("", "com.atproto.memberspace.putMembers", func(iv *inventory) (*actor, any) {
			var members []any
			for i := range 5 * iv.scale {
				members = append(members, map[string]any{"did": fmt.Sprintf("did:plc:member%018d", i), "read": true, "write": true})
			}
			return iv.alice, map[string]any{"space": iv.ref("second"), "members": members}
		}),
		post("", "com.atproto.memberspace.removeMembers", func(iv *inventory) (*actor, any) {
			var dids []string
			for i := range 5 * iv.scale {
				dids = append(dids, fmt.Sprintf("did:plc:member%018d", i))
			}
			return iv.alice, map[string]any{"space": iv.ref("second"), "dids": dids}
		}),
		{"POST /xrpc/com.atproto.space.authorizeSpaceSync", func(iv *inventory) inventoryCall {
			return xrpcPost(nil, "com.atproto.space.authorizeSpaceSync", map[string]any{
				"space": iv.space, "credentialKey": p256DIDKey(iv.t, newP256Key(iv.t)), "delegationToken": delegationTokenFor(iv.t, iv.carol, iv.space),
				"notify": map[string]any{"endpoint": iv.syncer.url, "token": "t2"},
			})
		}},
		{"POST /xrpc/com.atproto.space.notifyRepoUpdate", func(iv *inventory) inventoryCall {
			// As a writer on another PDS sends it.
			st := repoState(iv.t, iv.carol, iv.space)
			h, err := space.LtHashFromState(st.SetHash)
			if err != nil {
				iv.t.Fatal(err)
			}
			d := h.Digest()
			c := xrpcPost(nil, "com.atproto.space.notifyRepoUpdate", syncNotifyBody(iv.space, iv.carol.did, nextTID(""), d[:]))
			c.headers = service(iv, iv.carol, space.SpaceHostAud(iv.alice.did), "com.atproto.space.notifyRepoUpdate")
			return c
		}},
		{"POST /xrpc/com.atproto.space.notifyCredentialsRevoked", func(iv *inventory) inventoryCall {
			c := xrpcPost(nil, "com.atproto.space.notifyCredentialsRevoked", map[string]any{"space": iv.space, "credentials": []string{"a", "b"}})
			c.headers = service(iv, iv.alice, iv.carol.did, "com.atproto.space.notifyCredentialsRevoked")
			return c
		}},
		post("", "com.atproto.space.removeWriter", func(iv *inventory) (*actor, any) {
			removeMember(iv.t, iv.alice, iv.space, iv.bob)
			return iv.alice, map[string]any{"space": iv.space, "repo": iv.bob.did}
		}),
		{"POST /xrpc/com.atproto.space.importSpaceMeta", func(iv *inventory) inventoryCall {
			archive := iv.send(xrpcGet(iv.alice, "com.atproto.space.exportSpaceMeta", "space", iv.ref("second"))).Body.Bytes()
			c := xrpcPost(iv.alice, "com.atproto.space.importSpaceMeta", archive)
			c.headers["Content-Type"] = starContentType
			return c
		}},
		{"POST /xrpc/com.atproto.space.importRepo", func(iv *inventory) inventoryCall {
			archive := iv.send(xrpcGet(iv.carol, "com.atproto.space.getRepo", "space", iv.space, "repo", iv.carol.did)).Body.Bytes()
			c := xrpcPost(iv.carol, "com.atproto.space.importRepo", archive)
			c.headers["Content-Type"] = starContentType
			return c
		}},
		post("", "com.atproto.space.clearRecords", func(iv *inventory) (*actor, any) {
			return iv.carol, map[string]any{"space": iv.space, "repo": iv.carol.did}
		}),
		post("", "com.atproto.space.deleteSpace", func(iv *inventory) (*actor, any) {
			return iv.alice, map[string]any{"space": iv.ref("second")}
		}),

		// OAuth
		{"POST /oauth/par", func(iv *inventory) inventoryCall { return iv.parCall(inventoryKey(iv.t)) }},
		{"GET /oauth/authorize", func(iv *inventory) inventoryCall {
			_, c := iv.authorizeGet(inventoryKey(iv.t))
			return c
		}},
		{"POST /oauth/authorize", func(iv *inventory) inventoryCall { return iv.authorizePost(inventoryKey(iv.t), "accept") }},
		{"POST /oauth/authorize (reject)", func(iv *inventory) inventoryCall { return iv.authorizePost(inventoryKey(iv.t), "reject") }},
		{"POST /oauth/token (code)", func(iv *inventory) inventoryCall { return iv.exchange(inventoryKey(iv.t)) }},
		{"POST /oauth/token (refresh)", func(iv *inventory) inventoryCall {
			key := inventoryKey(iv.t)
			tok, _ := iv.must(iv.exchange(key))["refresh_token"].(string)
			return iv.oauthCall("/oauth/token", key, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok}})
		}},
		{"POST /oauth/revoke", func(iv *inventory) inventoryCall {
			key := inventoryKey(iv.t)
			tok, _ := iv.must(iv.exchange(key))["refresh_token"].(string)
			return iv.oauthCall("/oauth/revoke", key, url.Values{"token": {tok}})
		}},

		// account web pages
		{"GET /account", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "GET", path: "/account", cookie: iv.cookie}
		}},
		{"GET /account/signin", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "GET", path: "/account/signin?add=1", cookie: iv.cookie}
		}},
		{"POST /account/signin", func(iv *inventory) inventoryCall { return signinCall("alice", nil) }},
		{"POST /account/switch", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "POST", path: "/account/switch", cookie: iv.cookie, body: url.Values{"did": {iv.alice.did}}, want: 303}
		}},
		{"POST /account/revoke", func(iv *inventory) inventoryCall {
			iv.must(iv.exchange(inventoryKey(iv.t)))
			return inventoryCall{method: "POST", path: "/account/revoke", cookie: iv.cookie, body: url.Values{"did": {iv.alice.did}, "client_id": {inventoryClient}}, want: 303}
		}},
		{"GET /account/2fa", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "GET", path: "/account/2fa", cookie: iv.cookie}
		}},
		{"GET /account/2fa/totp", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "GET", path: "/account/2fa/totp", cookie: iv.cookie}
		}},
		{"GET /account/2fa/yubikey", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "GET", path: "/account/2fa/yubikey", cookie: iv.cookie}
		}},
		{"POST /account/2fa/email-code", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "POST", path: "/account/2fa/email-code", cookie: iv.cookie, body: url.Values{"did": {iv.alice.did}, "next": {"/account/2fa/totp"}}, want: 303}
		}},
		{"POST /account/2fa/totp", func(iv *inventory) inventoryCall {
			iv.account("totp")
			cookie := iv.signin("totp")
			return iv.addTOTP("totp", cookie)
		}},
		{"POST /account/2fa/backup-codes", func(iv *inventory) inventoryCall {
			cookie := iv.signinTOTP("totp")
			return inventoryCall{method: "POST", path: "/account/2fa/backup-codes", cookie: cookie,
				body: url.Values{"did": {iv.did("totp")}, "password": {inventoryPassword}, "current_code": {iv.totpCode("totp")}}}
		}},
		{"POST /account/signin (TOTP)", func(iv *inventory) inventoryCall { return signinCall("totp", nil) }},
		{"GET /account/signin/verify", func(iv *inventory) inventoryCall {
			cookie := iv.signin("totp")
			return inventoryCall{method: "GET", path: "/account/signin/verify", cookie: cookie}
		}},
		{"POST /account/signin/verify", func(iv *inventory) inventoryCall {
			cookie := iv.signin("totp")
			return inventoryCall{method: "POST", path: "/account/signin/verify", cookie: cookie, body: url.Values{"did": {iv.did("totp")}, "token": {iv.totpCode("totp")}}, want: 303}
		}},
		post(" (TOTP)", "com.atproto.server.createSession", func(iv *inventory) (*actor, any) {
			return nil, map[string]any{"identifier": "totp" + inventoryHandleDomain, "password": inventoryPassword, "authFactorToken": iv.totpCode("totp")}
		}),
		{"POST /account/2fa/remove", func(iv *inventory) inventoryCall {
			cookie := iv.signinTOTP("totp")
			var id string
			iv.scan(&id, "SELECT id FROM two_factor_credentials LIMIT 1")
			return inventoryCall{method: "POST", path: "/account/2fa/remove", cookie: cookie, want: 303,
				body: url.Values{"did": {iv.did("totp")}, "id": {id}, "password": {inventoryPassword}, "current_code": {iv.totpCode("totp")}}}
		}},
		{"POST /account/2fa/yubikey", func(iv *inventory) inventoryCall {
			// No YubiKey here: a wrong code runs everything but the insert.
			return inventoryCall{method: "POST", path: "/account/2fa/yubikey", cookie: iv.cookie, want: 400,
				body: url.Values{"did": {iv.alice.did}, "password": {inventoryPassword}, "code": {"cccccccccccccccccccccccccccccccccccccccccccc"}, "name": {"key"}}}
		}},
		{"POST /account/signout", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "POST", path: "/account/signout", cookie: iv.signin("alice"), body: url.Values{}, want: 303}
		}},

		// administration
		adminGet("com.atproto.admin.getAccountInfo", aliceDid("did")),
		adminGet("com.atproto.admin.getAccountInfos", func(iv *inventory) []string { return []string{"dids", iv.alice.did} }),
		adminGet("com.atproto.admin.getInviteCodes", none),
		adminPost("com.atproto.admin.disableInviteCodes", func(iv *inventory) any { return map[string]any{"accounts": []string{iv.bob.did}} }),
		adminPost("com.atproto.admin.disableAccountInvites", func(iv *inventory) any { return map[string]any{"account": iv.bob.did} }),
		adminPost("com.atproto.admin.enableAccountInvites", func(iv *inventory) any { return map[string]any{"account": iv.bob.did} }),
		adminPost("com.atproto.admin.sendEmail", func(iv *inventory) any {
			return map[string]any{"recipientDid": iv.bob.did, "senderDid": iv.alice.did, "content": "hello"}
		}),
		adminPost("com.atproto.admin.updateAccountEmail", func(iv *inventory) any {
			return map[string]any{"account": iv.fresh("mailed").did, "email": "mail2@example.com"}
		}),
		adminPost("com.atproto.admin.updateAccountHandle", func(iv *inventory) any {
			return map[string]any{"did": iv.fresh("moved").did, "handle": "moved2" + inventoryHandleDomain}
		}),
		adminPost("com.atproto.admin.updateAccountPassword", func(iv *inventory) any {
			return map[string]any{"did": iv.fresh("rekeyed").did, "password": "another-" + inventoryPassword}
		}),
		adminPost("com.atproto.admin.deleteAccount", func(iv *inventory) any { return map[string]any{"did": iv.fresh("removed").did} }),

		// sessions and accounts
		post("", "com.atproto.server.createAppPassword", func(iv *inventory) (*actor, any) { return iv.alice, map[string]any{"name": "app"} }),
		authed("com.atproto.server.listAppPasswords", none),
		post("", "com.atproto.server.revokeAppPassword", func(iv *inventory) (*actor, any) { return iv.alice, map[string]any{"name": "app"} }),
		authed("com.atproto.server.getAccountInviteCodes", none),
		authed("com.atproto.temp.checkSignupQueue", none),
		post("", "com.atproto.server.createSession", func(iv *inventory) (*actor, any) {
			return nil, map[string]any{"identifier": "alice" + inventoryHandleDomain, "password": inventoryPassword}
		}),
		{"POST /xrpc/com.atproto.server.refreshSession", func(iv *inventory) inventoryCall {
			return iv.refreshCall("com.atproto.server.refreshSession")
		}},
		{"POST /xrpc/com.atproto.server.deleteSession", func(iv *inventory) inventoryCall {
			return iv.refreshCall("com.atproto.server.deleteSession")
		}},
		post("", "com.atproto.server.createAccount", func(iv *inventory) (*actor, any) {
			return nil, map[string]any{"email": "newcomer@example.com", "handle": "newcomer" + inventoryHandleDomain, "password": inventoryPassword}
		}),
		{"POST /xrpc/com.atproto.server.createAccount (invite)", func(iv *inventory) inventoryCall {
			iv.s.config.RequireInvite = true
			iv.t.Cleanup(func() { iv.s.config.RequireInvite = false })
			code := iv.must(inventoryCall{method: "POST", path: "/xrpc/com.atproto.server.createInviteCode", headers: admin, body: map[string]any{"useCount": 1}})["code"]
			return xrpcPost(nil, "com.atproto.server.createAccount", map[string]any{
				"email": "invited@example.com", "handle": "invited" + inventoryHandleDomain, "password": inventoryPassword, "inviteCode": code,
			})
		}},
		{"POST /xrpc/com.atproto.server.createInviteCode", func(iv *inventory) inventoryCall {
			iv.s.config.RequireInvite = false
			return inventoryCall{method: "POST", path: "/xrpc/com.atproto.server.createInviteCode", headers: admin, body: map[string]any{"useCount": 1}}
		}},
		{"POST /xrpc/com.atproto.server.createInviteCodes", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "POST", path: "/xrpc/com.atproto.server.createInviteCodes", headers: admin, body: map[string]any{"useCount": 1, "codeCount": 5 * iv.scale}}
		}},
		post("", "com.atproto.server.reserveSigningKey", func(iv *inventory) (*actor, any) {
			return nil, map[string]any{"did": "did:plc:reserve00000000000000000"}
		}),
		post("", "com.atproto.server.reserveKemKey", func(iv *inventory) (*actor, any) {
			return nil, map[string]any{"did": "did:plc:reserve00000000000000000"}
		}),
		{"POST /xrpc/" + createAgentNSID, func(iv *inventory) inventoryCall {
			iv.s.config.AgentPrincipals = []string{iv.alice.did}
			return xrpcPost(iv.alice, createAgentNSID, map[string]any{})
		}},
		post("", "com.atproto.server.requestEmailConfirmation", func(iv *inventory) (*actor, any) { return iv.alice, nil }),
		post("", "com.atproto.server.confirmEmail", func(iv *inventory) (*actor, any) {
			return iv.alice, map[string]any{"email": "alice@example.com", "token": iv.code(iv.alice, "email_verification_code")}
		}),
		post("", "com.atproto.server.requestEmailUpdate", func(iv *inventory) (*actor, any) { return iv.alice, nil }),
		post("", "com.atproto.server.updateEmail", func(iv *inventory) (*actor, any) {
			return iv.alice, map[string]any{"email": "alice2@example.com", "token": iv.code(iv.alice, "email_update_code")}
		}),
		post("", "com.atproto.identity.requestPlcOperationSignature", func(iv *inventory) (*actor, any) { return iv.alice, nil }),
		post("", "com.atproto.identity.signPlcOperation", func(iv *inventory) (*actor, any) {
			return iv.alice, map[string]any{"token": iv.code(iv.alice, "plc_operation_code")}
		}),
		post("", "com.atproto.identity.submitPlcOperation", func(iv *inventory) (*actor, any) {
			iv.must(xrpcPost(iv.alice, "com.atproto.identity.requestPlcOperationSignature", nil))
			return iv.alice, iv.must(xrpcPost(iv.alice, "com.atproto.identity.signPlcOperation", map[string]any{"token": iv.code(iv.alice, "plc_operation_code")}))
		}),
		post("", "com.atproto.identity.updateHandle", func(iv *inventory) (*actor, any) {
			return iv.fresh("renamed"), map[string]any{"handle": "renamed2" + inventoryHandleDomain}
		}),
		post("", "com.atproto.server.requestPasswordReset", func(iv *inventory) (*actor, any) {
			return nil, map[string]any{"email": "carol@example.com"}
		}),
		post("", "com.atproto.server.resetPassword", func(iv *inventory) (*actor, any) {
			return nil, map[string]any{"token": iv.code(iv.carol, "password_reset_code"), "password": "another-password"}
		}),
		post("", "com.atproto.server.deactivateAccount", func(iv *inventory) (*actor, any) { return iv.fresh("sleeper"), map[string]any{} }),
		post("", "com.atproto.server.activateAccount", func(iv *inventory) (*actor, any) {
			a := iv.fresh("waker")
			iv.must(xrpcPost(a, "com.atproto.server.deactivateAccount", map[string]any{}))
			return a, nil
		}),
		{"GET /xrpc/com.atproto.admin.getSubjectStatus", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "GET", path: "/xrpc/com.atproto.admin.getSubjectStatus?did=" + url.QueryEscape(iv.alice.did), headers: admin}
		}},
		{"POST /xrpc/com.atproto.admin.updateSubjectStatus", func(iv *inventory) inventoryCall {
			return inventoryCall{method: "POST", path: "/xrpc/com.atproto.admin.updateSubjectStatus", headers: admin, body: map[string]any{
				"subject":  map[string]any{"$type": "com.atproto.admin.defs#repoRef", "did": iv.fresh("takendown").did},
				"takedown": map[string]any{"applied": true},
			}}
		}},
		post("", "com.atproto.server.requestAccountDelete", func(iv *inventory) (*actor, any) { return iv.account("goner0"), nil }),
		post("", "com.atproto.server.deleteAccount", func(iv *inventory) (*actor, any) {
			a := iv.fresh("goner")
			blob := iv.upload(a, "goner's blob")
			v := inventoryPost(1)
			v["embed"] = map[string]any{"$type": "app.bsky.embed.images", "images": []any{map[string]any{"alt": "", "image": blob}}}
			iv.must(xrpcPost(a, "com.atproto.repo.createRecord", record(a, "", v)))
			sp := createSpace(iv.t, a, spaceOpts{skey: "gone"})
			iv.spaceWrites(a, sp, 5*iv.scale)
			iv.must(xrpcPost(a, "com.atproto.server.requestAccountDelete", nil))
			return nil, map[string]any{"did": a.did, "password": inventoryPassword, "token": iv.code(a, "account_delete_code")}
		}),
	}
}

// inventoryTimers covers the background work that runs on a timer, on a
// database where none of it is due.
func inventoryTimers() []inventoryCase {
	timer := func(name string, run func(iv *inventory) error) inventoryCase {
		return inventoryCase{"timer: " + name, func(iv *inventory) inventoryCall {
			return inventoryCall{run: func() int {
				if err := run(iv); err != nil {
					iv.t.Errorf("%s: %v", name, err)
				}
				return 200
			}}
		}}
	}
	return []inventoryCase{
		timer("event retention, hourly", func(iv *inventory) error {
			return iv.s.evtpersister.pruneExpired(iv.t.Context(), time.Now())
		}),
		timer("OAuth tokens, hourly", func(iv *inventory) error {
			_, err := iv.s.pruneOauthTokens(iv.t.Context(), time.Now())
			return err
		}),
		timer("OAuth authorization requests, hourly", func(iv *inventory) error {
			_, err := iv.s.pruneOauthAuthorizationRequests(iv.t.Context(), time.Now())
			return err
		}),
		timer("space notification retries, every 10s", func(iv *inventory) error {
			iv.s.retrySpaceNotifications(iv.t.Context())
			return nil
		}),
		timer("spaces migration, every minute", func(iv *inventory) error {
			_, err := iv.s.spacesMigrationStep(iv.t.Context(), time.Now().Add(-time.Hour), time.Now())
			return err
		}),
		// A later one: the first has all the accounts to go through.
		timer("a start, until it listens", func(iv *inventory) error {
			listening := errors.New("listening")
			iv.s.listen = func(context.Context, string) (net.Listener, error) { return nil, listening }
			if err := iv.s.Serve(iv.t.Context()); !errors.Is(err, listening) {
				return fmt.Errorf("Serve: %w", err)
			}
			return nil
		}),
		{"timer: unchecked repos, once", func(iv *inventory) inventoryCall {
			iv.exec("UPDATE repos SET checked_rev = CASE did WHEN ? THEN '' ELSE COALESCE(rev, '') END", iv.alice.did)
			return timer("unchecked repos, once", func(iv *inventory) error { return iv.s.checkRepos(iv.t.Context()) }).setup(iv)
		}},
	}
}

// ref is the URI of one of alice's spaces.
func (iv *inventory) ref(skey string) string {
	return space.Ref{Authority: iv.alice.did, Type: testSpaceType, Skey: skey}.String()
}

// code reads a mailed code from the account's row.
func (iv *inventory) code(a *actor, column string) string {
	iv.t.Helper()
	var code string
	iv.scan(&code, "SELECT "+column+" FROM repos WHERE did = ?", a.did)
	return code
}

// refreshCall makes a fresh session and authenticates nsid with its refresh
// token.
func (iv *inventory) refreshCall(nsid string) inventoryCall {
	res := iv.must(xrpcPost(nil, "com.atproto.server.createSession", map[string]any{"identifier": "alice" + inventoryHandleDomain, "password": inventoryPassword}))
	tok, _ := res["refreshJwt"].(string)
	return inventoryCall{method: "POST", path: "/xrpc/" + nsid, headers: map[string]string{"Authorization": "Bearer " + tok}}
}

// addTOTP fills in the authenticator setup page.
func (iv *inventory) addTOTP(name string, cookie *http.Cookie) inventoryCall {
	encoded, secret := startTOTPSetup(iv.t, iv.s, cookie)
	return inventoryCall{method: "POST", path: "/account/2fa/totp", cookie: cookie, body: url.Values{
		"did": {iv.did(name)}, "secret": {encoded}, "name": {"phone"}, "code": {totp.Code(secret, time.Now())}, "password": {inventoryPassword},
	}}
}

// did is the DID of the account named.
func (iv *inventory) did(name string) string {
	iv.t.Helper()
	var did string
	iv.scan(&did, "SELECT did FROM actors WHERE handle = ?", name+inventoryHandleDomain)
	return did
}

// totpCode is a usable authenticator code for the account named. Codes work
// once, so the last use is forgotten.
func (iv *inventory) totpCode(name string) string {
	iv.t.Helper()
	did := "(SELECT did FROM actors WHERE handle = ?)"
	iv.exec("UPDATE two_factor_credentials SET last_step = 0 WHERE did = "+did, name+inventoryHandleDomain)
	var cred models.TwoFactorCredential
	iv.scan(&cred, "SELECT * FROM two_factor_credentials WHERE did = "+did, name+inventoryHandleDomain)
	return totp.Code(cred.Secret, time.Now())
}

// signinTOTP signs in with a second factor.
func (iv *inventory) signinTOTP(name string) *http.Cookie {
	iv.t.Helper()
	cookie := iv.signin(name)
	return iv.sessionCookie(iv.send(inventoryCall{method: "POST", path: "/account/signin/verify", cookie: cookie, body: url.Values{"did": {iv.did(name)}, "token": {iv.totpCode(name)}}}))
}

// inventoryResult is what one case sent to the database.
type inventoryResult struct {
	Name   string         `json:"name"`
	Status int            `json:"status"`
	Nanos  time.Duration  `json:"nanos"`
	Stmts  []recordedStmt `json:"stmts"`
}

func (iv *inventory) measure(c inventoryCase) inventoryResult {
	call := c.setup(iv)
	iv.settle()
	iv.rec.take()
	start := time.Now()
	var status int
	var detail string
	if call.run != nil {
		status = call.run()
	} else {
		w := iv.send(call)
		status, detail = w.Code, w.Body.String()
	}
	took := time.Since(start)
	iv.settle()
	if call.want == 0 {
		call.want = 200
	}
	if status != call.want {
		iv.t.Errorf("%s: status %d, want %d: %.300s", c.name, status, call.want, detail)
	}
	return inventoryResult{Name: c.name, Status: status, Nanos: took, Stmts: iv.rec.take()}
}

func TestSQLInventory(t *testing.T) {
	scale := 1
	if v := os.Getenv("COCOON_SQL_INVENTORY_SCALE"); v != "" {
		if _, err := fmt.Sscan(v, &scale); err != nil {
			t.Fatal(err)
		}
	}
	importBatches(t, usualBatchRows, importBatchBytes, usualPageRows)
	iv := newInventory(t, scale)
	var results []inventoryResult
	covered := map[string]bool{}
	recorded := map[string]bool{}
	for _, c := range append(inventoryCases(), inventoryTimers()...) {
		r := iv.measure(c)
		results = append(results, r)
		if scale == 1 {
			checkSQLBudget(t, r.Name, r.Stmts)
		}
		route, _, _ := strings.Cut(c.name, " (")
		covered[route] = true
		for _, s := range r.Stmts {
			recorded[s.SQL] = true
		}
	}
	if os.Getenv("COCOON_SQL_INVENTORY_POSTGRES") == "" {
		checkReferencePlans(t, iv.s, results)
		checkWholeReads(t, iv.s, results)
	}
	// A budget is a limit, so it wouldn't show if db.ReadAll went past the
	// recorder.
	for _, q := range []*sqliteread.Query{servedRepoQuery, didByHandleQuery, recordQueries[recordQuery{notTakenDown: true}], recordsQueries[recordsQuery{}]} {
		if !recorded[q.SQL()] {
			t.Errorf("the recorder hasn't seen %s", q.SQL())
		}
	}
	for _, r := range iv.s.echo.Routes() {
		// A HEAD request runs the GET route's handler.
		if name := strings.Replace(r.Method, "HEAD", "GET", 1) + " " + r.Path; !covered[name] && !strings.HasPrefix(r.Path, "/static") && r.Method != "echo_route_not_found" {
			t.Errorf("no inventory case for %s", name)
		}
	}
	if out := os.Getenv("COCOON_SQL_INVENTORY"); out != "" {
		b, err := json.MarshalIndent(results, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// checkReferencePlans looks at how SQLite finds which records name a blob. Given
// no more than the account or the space, it goes through all the blobs there, most
// of the time under the write lock. That is only right for a statement that wants
// them all.
func checkReferencePlans(t *testing.T, s *Server, results []inventoryResult) {
	t.Helper()
	all := []string{
		"SELECT COUNT(DISTINCT blob_cid) FROM public_blob_refs", // checkAccountStatus
		"FROM public_blob_refs WHERE did = ? LIMIT ?",           // an import
		"FROM space_record_blobs WHERE did = ? LIMIT ?",         // a deletion of the account
		"WHERE record_uri IN (SELECT uri FROM space_records",    // or of a space
		"` LIMIT 1", // gorm reads a table's columns so
	}
	seen := map[string]bool{}
	for _, r := range results {
		for _, stmt := range r.Stmts {
			sql := stmt.SQL
			if seen[sql] || !strings.Contains(sql, "public_blob_refs") && !strings.Contains(sql, "space_record_blobs") ||
				strings.HasPrefix(sql, "INSERT") || slices.ContainsFunc(all, func(part string) bool { return strings.Contains(sql, part) }) {
				continue
			}
			seen[sql] = true
			if count := strings.ToLower(sql); stmt.Tx != 0 && (strings.Contains(count, "count(*) from public_blob_refs") || strings.Contains(count, "count(*) from space_record_blobs")) {
				t.Errorf("%s counts all the records that name a blob, under the write lock: %s", r.Name, sql)
			}
			var plan []struct{ Detail string }
			args := make([]any, strings.Count(sql, "?"))
			for i := range args {
				args[i] = "1"
			}
			if err := s.db.Raw(t.Context(), "EXPLAIN QUERY PLAN "+sql, nil, args...).Scan(&plan).Error; err != nil {
				t.Errorf("%s: %v", sql, err)
				continue
			}
			for _, step := range plan {
				words := strings.Fields(step.Detail)
				refs := len(words) > 1 && slices.Contains([]string{"public_blob_refs", "space_record_blobs", "b"}, words[1])
				if strings.Contains(step.Detail, "TEMP B-TREE") || refs && (words[0] == "SCAN" && !scansRare.MatchString(step.Detail) || strings.HasSuffix(step.Detail, "(did=?)")) || strings.HasSuffix(step.Detail, "(did=? AND space=?)") {
					t.Errorf("%s goes through too much: %s\n%v", r.Name, sql, plan)
				}
			}
		}
	}
	if len(seen) < 10 {
		t.Errorf("only %d statements on the references of blobs", len(seen))
	}
}

// readsWhole has the statements that go through more rows of a table, an account
// or a space than they return or change, by a part of their text, and why.
var readsWhole = map[string]string{
	"SELECT count(*) FROM `repos` WHERE 1 = 1": "the health check, which keeps the counts for a while",
	"SELECT count(*) FROM `spaces_migrations`": "the same",
	"AS repo_blocks, (SELECT data FROM":        "checkAccountStatus counts",
	"WITH RECURSIVE collection(nsid)":          "describeRepo, which goes from one collection to the next",
	"SELECT root, (SELECT value FROM blocks":   "getRepo returns them all",
	"SELECT COUNT(*) FROM records WHERE did":   "an import, which has just replaced them all",
	"FROM repos WHERE checked_rev IS DISTINCT": "checkRepos returns them all: the index has only the unchecked ones",

	// Few for each account.
	"FROM two_factor_credentials WHERE did":                                 "authenticators",
	"FROM two_factor_backup_codes WHERE did":                                "at most a set of codes",
	"FROM oauth_tokens WHERE sub = ? AND":                                   "the account page lists the apps",
	"FROM `reserved_keys` WHERE did = ? ORDER BY created_at, key_did LIMIT": "keys reserved for a new account",
	"FROM `reserved_kem_keys` WHERE did = ? ORDER BY":                       "the same",
	"DELETE FROM invite_code_uses WHERE code IN (":                          "a deletion of the account",
	"FROM invite_codes c) AS codes":                                         "invite codes, a list with a sum for each",

	// The whole of a space goes.
	"SELECT DISTINCT `collection` FROM `space_records`":            "clearRecords",
	"WHERE record_uri IN (SELECT uri FROM space_records WHERE did": "clearRecords, deleteSpace and an import",

	// Tables that stay small.
	"FROM unfinished_imports":                                         "the imports that a stop interrupted",
	"FROM account_deletions WHERE events_before IS NULL":              "the accounts deleted in the last days, whose events aren't gone yet",
	"FROM `space_syncer_notification_retries` WHERE notice_json LIKE": "what couldn't be delivered yet",
	"WHERE 1 = 0":            "takes the write lock and reads nothing",
	"FROM reserved_keys":     "there is a limit for all of them",
	"FROM reserved_kem_keys": "the same",
}

// wholeColumns are the columns that many rows have in common, and wholeResult is
// a statement that wants every row it finds by them.
var (
	wholeColumns = regexp.MustCompile(`\b(did|space|sub|repo|used_by)=\?`)
	wholeResult  = regexp.MustCompile("(?i)^(select .* from|delete from|update) [`a-z_]+ (set .* )?where ((did|space|sub|repo) (= \\?|in \\(\\?\\))( and )?){1,2}( order by [a-z_, ]+)?$")
	aggregate    = regexp.MustCompile(`(?i)\b(count|distinct)\b`)
	// scansRare is a step through an index of rows that only older versions leave,
	// which a start looks for: as a rule it is empty.
	scansRare = regexp.MustCompile(`^SCAN \w+ USING (COVERING )?INDEX idx_(\w+_alpha_\w+|repos_outdated|repos_written_by_older|space_record_blobs_unplaced|sessions_legacy)$`)
)

// checkWholeReads finds the statements that go through all the rows a table has,
// or has of an account or a space, for a few of them: SQLite has nothing to find
// them by but the start of an index, and no LIMIT ends it. It doesn't see a LIMIT
// that takes long to reach because of a condition that isn't in the index, nor
// rows that the server reads and leaves out.
func checkWholeReads(t *testing.T, s *Server, results []inventoryResult) {
	t.Helper()
	// The columns of each unique index, as a plan writes them.
	unique := map[string]bool{}
	var indexes []struct{ Name, Cols string }
	if err := s.db.Raw(t.Context(), `SELECT l.name AS name, (SELECT group_concat(name, '=? AND ') FROM pragma_index_info(l.name)) AS cols
		FROM sqlite_master m, pragma_index_list(m.name) l WHERE m.type = 'table' AND l."unique"`, nil).Scan(&indexes).Error; err != nil {
		t.Fatal(err)
	}
	for _, i := range indexes {
		unique[i.Name+" ("+i.Cols+"=?)"] = true
	}
	seen, used := map[string]bool{}, map[string]bool{}
	for _, r := range results {
		for _, stmt := range r.Stmts {
			if seen[stmt.Norm] || !slices.Contains([]string{"select", "update", "delete"}, stmt.Kind) || strings.Contains(stmt.SQL, "sqlite_master") {
				continue
			}
			seen[stmt.Norm] = true
			all := wholeResult.MatchString(stmt.Norm) && !aggregate.MatchString(stmt.Norm)
			var plan []struct{ Detail string }
			args := make([]any, strings.Count(stmt.SQL, "?"))
			for i := range args {
				args[i] = "1"
			}
			if err := s.db.Raw(t.Context(), "EXPLAIN QUERY PLAN "+stmt.SQL, nil, args...).Scan(&plan).Error; err != nil {
				t.Errorf("%s: %v", stmt.SQL, err)
				continue
			}
			var whole []string
			sorted := false
			for _, step := range plan {
				_, index, _ := strings.Cut(strings.TrimSuffix(step.Detail, " LEFT-JOIN"), " INDEX ")
				_, by, _ := strings.Cut(strings.TrimSuffix(index, ")"), "(")
				if strings.HasPrefix(step.Detail, "SCAN") && step.Detail != "SCAN CONSTANT ROW" && !scansRare.MatchString(step.Detail) ||
					by != "" && !all && !unique[index] && strings.Trim(wholeColumns.ReplaceAllString(by, ""), " AND") == "" {
					whole = append(whole, step.Detail)
				}
				sorted = sorted || strings.HasPrefix(step.Detail, "USE TEMP B-TREE")
			}
			if len(whole) == 0 || strings.Contains(stmt.SQL, "LIMIT") && !sorted {
				continue
			}
			known := false
			for part := range readsWhole {
				if strings.Contains(stmt.Norm, part) {
					used[part], known = true, true
				}
			}
			if !known {
				t.Errorf("%s goes through too much: %s\n%q", r.Name, stmt.Norm, whole)
			}
		}
	}
	for part := range readsWhole {
		if !used[part] {
			t.Errorf("no statement with %q goes through too much any more", part)
		}
	}
}
