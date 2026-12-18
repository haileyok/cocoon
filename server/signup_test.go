package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
	"gitlab.com/yawning/secp256k1-voi/secec"
)

// signupPLC is a PLC directory that keeps each DID's log, and can fail as a
// real one does.
type signupPLC struct {
	mu   sync.Mutex
	logs map[string][]map[string]any
	// data answers for the state of DIDs that have no log here.
	data map[string]identity.DidData
	// down refuses every request.
	down bool
	// onPost decides the fate of an operation. store, called at most once,
	// has it accepted. What onPost returns is the answer; nil is success.
	onPost func(store func()) *plcAnswer
	// onGet, if set, runs once, between the next question's answer and the
	// server hearing it.
	onGet func()
}

// plcAnswer is a status, or no answer at all.
type plcAnswer struct {
	status int
	lost   bool
}

func newSignupPLC() *signupPLC { return &signupPLC{logs: map[string][]map[string]any{}} }

func opCID(op map[string]any) string {
	b, err := lexdata.EncodeCBOR(op)
	if err != nil {
		panic(err)
	}
	return cbor.ComputeCID(cbor.CodecDagCBOR, b).String()
}

func (p *signupPLC) clone() *signupPLC {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := newSignupPLC()
	for did, log := range p.logs {
		c.logs[did] = slices.Clone(log)
	}
	return c
}

// live lists the DIDs that exist and have no tombstone.
func (p *signupPLC) live() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for did, log := range p.logs {
		if log[len(log)-1]["type"] != "plc_tombstone" {
			out = append(out, did)
		}
	}
	slices.Sort(out)
	return out
}

func (p *signupPLC) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := p.answer(r)
	if r.Method == http.MethodGet {
		p.mu.Lock()
		hook := p.onGet
		p.onGet = nil
		p.mu.Unlock()
		if hook != nil {
			hook()
		}
	}
	return resp, err
}

func (p *signupPLC) answer(r *http.Request) (*http.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	if p.down {
		return nil, errors.New("connection refused")
	}
	respond := func(code int, body any) (*http.Response, error) {
		b, _ := json.Marshal(body)
		return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Request: r,
			Body: io.NopCloser(bytes.NewReader(b))}, nil
	}
	did, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	log := p.logs[did]
	if r.Method == http.MethodGet {
		if len(log) > 0 && rest == "" {
			last := log[len(log)-1]
			return respond(200, map[string]any{"@context": []string{"https://www.w3.org/ns/did/v1"}, "id": did, "alsoKnownAs": last["alsoKnownAs"]})
		}
		if data, ok := p.data[did]; ok && rest == "data" {
			return respond(200, data)
		}
		if len(log) == 0 || rest != "log/audit" {
			return respond(404, map[string]string{"message": "DID not registered: " + did})
		}
		var entries []map[string]any
		for _, op := range log {
			entries = append(entries, map[string]any{"did": did, "operation": op, "cid": opCID(op), "nullified": false})
		}
		return respond(200, entries)
	}

	var op map[string]any
	if err := json.NewDecoder(r.Body).Decode(&op); err != nil {
		return nil, err
	}
	// As did-plc's assureValidNextOp: a second genesis operation is misordered.
	valid := false
	if len(log) == 0 {
		var typed plc.Operation
		b, _ := json.Marshal(op)
		_ = json.Unmarshal(b, &typed)
		made, err := plc.DidFromOp(&typed)
		valid = err == nil && made == did && op["prev"] == nil && op["type"] == "plc_operation"
	} else {
		valid = op["prev"] == opCID(log[len(log)-1]) && log[len(log)-1]["type"] != "plc_tombstone"
	}
	if !valid {
		return respond(400, map[string]string{"message": "Operations not correctly ordered"})
	}
	store := func() { p.logs[did] = append(p.logs[did], op) }
	var answer *plcAnswer
	if p.onPost != nil {
		answer = p.onPost(store)
	} else {
		store()
	}
	switch {
	case answer == nil:
		return respond(200, nil)
	case answer.lost:
		return nil, errors.New("connection reset by peer")
	}
	return respond(answer.status, map[string]string{"message": "injected"})
}

const (
	signupHandle   = "newcomer.pds.test"
	signupEmail    = "newcomer@test.invalid"
	signupPassword = "correct-horse-battery-staple"
	signupInvite   = "signup-invite"
	broughtDid     = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"

	// What a signup is told when one of these is taken.
	signupHandleTaken = "400 Handle already taken: " + signupHandle
	signupEmailTaken  = "400 Email already taken: " + signupEmail
	signupInviteTaken = "400 Provided invite code not available"
)

var signupKinds = []string{"new", "brought", "agent"}

// signupWorld is a server, its database and its PLC directory.
type signupWorld struct {
	t    *testing.T
	mdb  *modelDB
	plc  *signupPLC
	s    *Server
	kind string

	broughtKey *atcrypto.K256PrivateKey // the key the brought DID's document names
	relay      *relayView
	stopRelay  func()
	refreshJwt string // of the last signup that succeeded, not yet used

	// lookUp, if set, answers for the network beyond the PLC directory: TXT queries,
	// and requests to other hosts.
	lookUp func(ctx context.Context, name string) ([]string, error)
}

// newSignupWorld starts a server on an empty database, with what kind needs.
func newSignupWorld(t *testing.T, mdb *modelDB, kind string) *signupWorld {
	t.Helper()
	w := &signupWorld{t: t, mdb: mdb, plc: newSignupPLC(), kind: kind, broughtKey: testBroughtKey()}
	w.start(false)
	ctx := context.Background()
	if err := w.s.db.Create(ctx, &models.InviteCode{Code: signupInvite, RemainingUseCount: 3}, nil).Error; err != nil {
		t.Fatal(err)
	}
	if kind == "brought" {
		w.reserveBroughtKeys()
	}
	return w
}

// reserveBroughtKeys stores the keys that the brought DID's document names.
func (w *signupWorld) reserveBroughtKeys() {
	w.t.Helper()
	did := broughtDid
	kem := testBroughtKem()
	for _, row := range []any{
		&models.ReservedKey{KeyDid: w.broughtKey.PublicKey().DIDKey(), Did: &did, PrivateKey: w.broughtKey.Bytes(), CreatedAt: time.Now()},
		&models.ReservedKemKey{KeyDid: kem.PublicKey().DIDKey(), Did: &did, PrivateKey: kem.Bytes(), CreatedAt: time.Now()},
	} {
		if err := w.s.db.Create(context.Background(), row, nil).Error; err != nil {
			w.t.Fatal(err)
		}
	}
}

var testBroughtKey = sync.OnceValue(func() *atcrypto.K256PrivateKey {
	k, err := atcrypto.GenerateK256()
	if err != nil {
		panic(err)
	}
	return k
})

var testBroughtKem = sync.OnceValue(func() *atcrypto.P256PrivateKey {
	k, err := atcrypto.GenerateP256()
	if err != nil {
		panic(err)
	}
	return k
})

// start starts the server on the world's database. After a crash, replay has
// its relay read the stored events first.
func (w *signupWorld) start(replay bool) {
	t := w.t
	t.Helper()
	jwk, kid, err := derivePublicJWK(modelServerKey(), "")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		db: w.mdb.wrap(), logger: discardLogger(), privateKey: modelServerKey(), publicJwk: jwk, publicKid: kid,
		config: &config{
			Version: "test", Did: testDid, Hostname: testHostname, AdminPassword: "admin-test-password",
			SessionCookieKey: "cocoon-test-session", RequireInvite: true,
		},
	}
	s.repoman = NewRepoMan(s)
	if s.evtpersister, err = NewDbPersister(w.mdb.gdb, time.Hour); err != nil {
		t.Fatal(err)
	}
	s.evtman = firehose.NewEventManager(s.evtpersister)
	cli := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if w.lookUp == nil || r.URL.Host == "plc.test" {
			return w.plc.RoundTrip(r)
		}
		_, err := w.lookUp(r.Context(), r.URL.Host)
		return nil, cmp.Or(err, errors.New("connection refused"))
	})}
	if s.plcClient, err = plc.NewClient(&plc.ClientArgs{H: cli, Service: "https://plc.test", PdsHostname: testHostname, RotationKey: modelRotationKey()}); err != nil {
		t.Fatal(err)
	}
	cache := identity.NewMemCache(100)
	if err := cache.PutDoc(broughtDid, &identity.DidDoc{Id: broughtDid, VerificationMethods: []identity.DidDocVerificationMethod{{
		Id: broughtDid + "#atproto", Type: "Multikey", Controller: broughtDid, PublicKeyMultibase: w.broughtKey.PublicKey().Multibase(),
	}}}); err != nil {
		t.Fatal(err)
	}
	txt := func(ctx context.Context, name string) ([]string, error) {
		if w.lookUp == nil {
			return nil, errors.New("no DNS in tests")
		}
		return w.lookUp(ctx, name)
	}
	s.passport = identity.NewPassport(cli, cache, identity.WithPlcURL("https://plc.test"), identity.WithTXTLookup(txt))
	attachOauthProvider(t, s)
	s.echo = echo.New()
	s.echo.Validator = newTestValidator()
	s.addRoutes()
	w.s = s

	var since *int64
	if replay {
		since = new(int64)
	}
	evts, stop, err := s.evtman.Subscribe(context.Background(), "relay", nil, since)
	if err != nil {
		t.Fatal(err)
	}
	w.stopRelay = stop
	w.relay = &relayView{t, s, evts, repomodel.NewConsumer(func(did string) *secec.PublicKey {
		key, err := secec.NewPrivateKey(mustRepoActor(t, s, did).SigningKey)
		if err != nil {
			t.Fatal(err)
		}
		return key.PublicKey()
	})}
}

func (w *signupWorld) post(ctx context.Context, nsid, auth string, body any) (int, map[string]any) {
	r := httptest.NewRequest("POST", "/xrpc/"+nsid, nil).WithContext(ctx)
	if body != nil {
		b, _ := json.Marshal(body)
		r = httptest.NewRequest("POST", "/xrpc/"+nsid, bytes.NewReader(b)).WithContext(ctx)
		r.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		r.Header.Set("Authorization", "Bearer "+auth)
	}
	rec := httptest.NewRecorder()
	w.s.echo.ServeHTTP(rec, r)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// signUp asks for the account, with changes made to the request. It returns
// the DID, or the error.
func (w *signupWorld) signUp(ctx context.Context, changes map[string]any) (did, failure string) {
	w.t.Helper()
	if w.kind == "agent" {
		res, err := w.s.CreateAgent(ctx, CreateAgentArgs{Handle: signupHandle, Principal: "did:plc:cccccccccccccccccccccccc"})
		if err != nil {
			return "", err.Error()
		}
		return res.Did, ""
	}
	body := map[string]any{"handle": signupHandle, "email": signupEmail, "password": signupPassword, "inviteCode": signupInvite}
	token := ""
	if w.kind == "brought" {
		body["did"] = broughtDid
		token = mintServiceAuthToken(w.t, w.broughtKey.Bytes(), broughtDid, testDid, "com.atproto.server.createAccount", time.Now().Add(time.Minute))
	}
	maps.Copy(body, changes)
	code, res := w.post(ctx, "com.atproto.server.createAccount", token, body)
	if code != 200 {
		return "", fmt.Sprint(code, " ", res["message"])
	}
	w.refreshJwt = res["refreshJwt"].(string)
	return res["did"].(string), ""
}

func (w *signupWorld) count(table, where string, args ...any) int {
	w.t.Helper()
	var n int64
	if err := w.s.db.Client().Table(table).Where(where, args...).Count(&n).Error; err != nil {
		w.t.Fatal(err)
	}
	return int(n)
}

// check requires the account to exist whole, announced and paid for, or not
// at all, and returns its DID if it exists. Either way every DID in the PLC
// directory must have its keys here.
func (w *signupWorld) check() (did string) {
	w.t.Helper()
	ctx := context.Background()
	// Events whose COMMIT only looked failed may wait for the next ones.
	w.s.evtpersister.Lk.Lock()
	w.s.evtpersister.broadcastStored(ctx)
	w.s.evtpersister.Lk.Unlock()

	// The session is stored, and its tokens were the ones handed out.
	if w.refreshJwt != "" {
		if code, res := w.post(ctx, "com.atproto.server.refreshSession", w.refreshJwt, nil); code != 200 {
			w.t.Errorf("the refresh token handed out is refused: %d %v", code, res)
		}
		w.refreshJwt = ""
	}

	var repos []models.Repo
	if err := w.s.db.Client().Find(&repos).Error; err != nil {
		w.t.Fatal(err)
	}
	invites := 3
	if w.kind != "agent" && len(repos) == 1 {
		invites = 2
	}
	if got := w.s.inviteRemaining(w.t, signupInvite); got != invites {
		w.t.Errorf("%d invite uses remain with %d accounts, want %d", got, len(repos), invites)
	}
	reserved := w.count("reserved_keys", "true") + w.count("reserved_kem_keys", "true")
	events := w.storedEvents()
	for _, did := range w.plc.live() {
		if w.count("repos", "did = ?", did)+w.count("pending_signups", "did = ?", did) != 1 {
			w.t.Errorf("the keys of %s, which is published, are not stored exactly once", did)
		}
	}

	if len(repos) == 0 {
		if a, b := w.count("actors", "true"), w.count("blocks", "true"); a+b+len(events)+w.count("spaces_migrations", "true") != 0 {
			w.t.Errorf("without an account there are %d actors, %d blocks, and events %v", a, b, events)
		}
		if w.kind == "brought" && reserved != 2 {
			w.t.Errorf("%d of the 2 key reservations are left without an account", reserved)
		}
		return ""
	}
	if len(repos) > 1 {
		w.t.Fatalf("%d accounts", len(repos))
	}
	repo := repos[0]
	if w.count("actors", "did = ? AND handle = ?", repo.Did, signupHandle) != 1 {
		w.t.Error("the account has no handle")
	}
	if w.count("blocks", "did = ?", repo.Did) != 2 || len(repo.Root) == 0 || repo.Rev == "" {
		w.t.Error("the account has no repo")
	}
	if w.count("blocks", "did = ? AND rev = ?", repo.Did, repo.Rev) != 2 {
		w.t.Error("the repo's blocks don't have the rev of their commit, which getRepo's since goes by")
	}
	if w.count("pending_signups", "true") != 0 {
		w.t.Error("the account's pending signup is still there")
	}
	want := "identity account commit sync"
	if w.kind == "brought" {
		want = ""
		if reserved != 0 {
			w.t.Errorf("%d used key reservations are left", reserved)
		}
		if !repo.Deactivated || w.count("spaces_migrations", "did = ?", repo.Did) != 1 {
			w.t.Error("a brought DID must start deactivated, with its spaces migration registered")
		}
	}
	if got := strings.Join(events, " "); got != want {
		w.t.Errorf("announced with %q, want %q", got, want)
	}
	return repo.Did
}

func (w *signupWorld) storedEvents() []string {
	w.t.Helper()
	var types []string
	if err := w.s.db.Client().Model(&models.EventRecord{}).Order("seq").Pluck("type", &types).Error; err != nil {
		w.t.Fatal(err)
	}
	return types
}

// again has the person try once more, with nothing in the way, and requires
// that they end up with the one account, which works.
func (w *signupWorld) again(existing string) {
	w.t.Helper()
	ctx := context.Background()
	did, failure := w.signUp(ctx, nil)
	if existing != "" {
		want := map[string]string{"new": signupHandleTaken, "brought": "400 an account with this did already exists on this server", "agent": "handle not available: " + signupHandle}[w.kind]
		if failure != want {
			w.t.Errorf("trying again with an account there: %q %q, want %q", did, failure, want)
		}
		did = existing
	} else if failure != "" {
		w.t.Fatalf("trying again: %s", failure)
	}
	if got := w.check(); got != did {
		w.t.Errorf("the account is %s, want %s", got, did)
	}
	if w.kind == "agent" {
		return
	}
	code, res := w.post(ctx, "com.atproto.server.createSession", "", map[string]string{"identifier": signupHandle, "password": signupPassword})
	if code != 200 {
		w.t.Fatalf("signing in: %d %v", code, res)
	}
	if code, res := w.post(ctx, "com.atproto.repo.createRecord", res["accessJwt"].(string), map[string]any{
		"repo": did, "collection": "com.example.record", "record": map[string]any{"$type": "com.example.record", "n": 1},
	}); code != 200 {
		w.t.Errorf("writing a record: %d %v", code, res)
	}
	if w.kind == "new" {
		var types []string
		for end := time.Now().Add(5 * time.Second); (len(types) == 0 || types[len(types)-1] != "#commit") && time.Now().Before(end); time.Sleep(time.Millisecond) {
			types = append(types, w.relay.follow()...)
		}
		if got := strings.Join(types, " "); got != "#identity #account #commit #sync #commit" {
			w.t.Errorf("a relay saw %s", got)
		}
	}
}

// signupDBs makes databases for one test, reusing a Postgres schema.
func signupDBs(t *testing.T, backend string) func() *modelDB {
	if backend == "sqlite" {
		return func() *modelDB {
			mdb, err := newModelSQLite(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(mdb.close)
			return mdb
		}
	}
	var mdb *modelDB
	return func() *modelDB {
		if mdb != nil {
			if err := mdb.empty(); err != nil {
				t.Fatal(err)
			}
			return mdb
		}
		var err error
		if mdb, err = newModelPostgres(t); err != nil {
			t.Fatal(err)
		}
		return mdb
	}
}

// TestSignupFaults fails or interrupts creating an account at every database
// statement. The account then exists whole or not at all, whatever was
// answered, and trying again gets the person one working account, for one use
// of their invite and one DID.
func TestSignupFaults(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		modes := []faultMode{faultError, faultCancel, faultCancelAfter}
		if backend == "postgres" {
			modes = append(modes, faultLostAck)
		}
		for _, kind := range signupKinds {
			for _, mode := range modes {
				t.Run(kind+"/"+mode.String(), func(t *testing.T) {
					t.Parallel()
					next := signupDBs(t, backend)
					for at := 0; ; at++ {
						w := newSignupWorld(t, next(), kind)
						ctx, cancel := context.WithCancel(context.Background())
						w.mdb.faults.arm(at, mode, cancel)
						did, failure := w.signUp(ctx, nil)
						stmts, hit := w.mdb.faults.disarm()
						cancel()
						if failure == "" && hit == "" {
							if at < 15 {
								t.Fatalf("only %d statements: %q", at, stmts)
							}
							w.stopRelay()
							return
						}
						existing := w.check()
						if failure == "" && did != existing {
							t.Errorf("answered with %s, but the account is %q", did, existing)
						}
						if mode != faultError && mode != faultLostAck && existing == "" && len(w.plc.live()) > 0 {
							t.Errorf("a client that left stopped its signup after the DID was published")
						}
						w.again(existing)
						if n := len(w.plc.logs); n != 1 && kind != "brought" {
							t.Errorf("%d DIDs were made", n)
						}
						w.stopRelay()
						if t.Failed() {
							t.Fatalf("with %s at statement %d (%.100s): answered %q %q", mode, at, hit, did, failure)
						}
					}
				})
			}
		}
	})
}

// TestSignupCrash stops the server at every database statement of creating an
// account, and before and after the PLC directory accepts its DID. What is on
// disk then must be enough for a new server to finish the signup when the
// person tries again, or to retire the DID when they don't.
func TestSignupCrash(t *testing.T) {
	for _, kind := range signupKinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			type image struct {
				at   string
				path string
				plc  *signupPLC
			}
			var images []image
			mdb, err := newModelSQLite(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			w := newSignupWorld(t, mdb, kind)
			snapshot := func(at string, plc *signupPLC) {
				path := filepath.Join(t.TempDir(), "cocoon.db")
				for _, suffix := range []string{"", "-wal"} {
					b, err := os.ReadFile(mdb.path + suffix)
					if err != nil && suffix == "" {
						t.Fatal(err)
					}
					if err := os.WriteFile(path+suffix, b, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				images = append(images, image{at, path, plc})
			}
			// The PLC directory is locked while it decides on an operation.
			plcState := func() *signupPLC {
				c := newSignupPLC()
				for did, log := range w.plc.logs {
					c.logs[did] = slices.Clone(log)
				}
				return c
			}
			w.plc.onPost = func(store func()) *plcAnswer {
				snapshot("before PLC accepts", plcState())
				store()
				snapshot("after PLC accepts", plcState())
				return nil
			}
			mdb.faults.mu.Lock()
			mdb.faults.hook = func(query string) { snapshot("before "+query, plcState()) }
			mdb.faults.mu.Unlock()
			if _, failure := w.signUp(context.Background(), nil); failure != "" {
				t.Fatal(failure)
			}
			mdb.faults.mu.Lock()
			mdb.faults.hook = nil
			mdb.faults.mu.Unlock()
			w.stopRelay()
			mdb.close()

			halfway := 0
			for i, img := range images {
				for _, then := range []string{"try again", "give up"} {
					// Each continuation needs its own copy.
					path := img.path + "." + then[:3]
					for _, suffix := range []string{"", "-wal"} {
						b, err := os.ReadFile(img.path + suffix)
						if err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(path+suffix, b, 0o600); err != nil {
							t.Fatal(err)
						}
					}
					mdb, err := openModelSQLite(path)
					if err != nil {
						t.Fatal(err)
					}
					w := &signupWorld{t: t, mdb: mdb, plc: img.plc.clone(), kind: kind, broughtKey: testBroughtKey()}
					w.start(true)
					existing := w.check()
					if existing == "" && len(w.plc.live()) > 0 {
						halfway++
					}
					if then == "give up" {
						if err := w.s.retirePendingSignups(context.Background(), time.Now().Add(2*pendingSignupTTL)); err != nil {
							t.Errorf("retiring: %v", err)
						}
						if n := w.count("pending_signups", "true"); n != 0 {
							t.Errorf("%d pending signups are left", n)
						}
						if live := w.plc.live(); kind != "brought" && strings.Join(live, " ") != existing {
							t.Errorf("DIDs %v are published, and the account is %q", live, existing)
						}
					}
					w.again(existing)
					w.stopRelay()
					mdb.close()
					if t.Failed() {
						t.Fatalf("after a crash %.100s (image %d), then %s", img.at, i, then)
					}
				}
			}
			if kind != "brought" && halfway == 0 {
				t.Error("no crash fell between publishing the DID and storing the account")
			}
			t.Logf("%d crash points", len(images))
		})
	}
}

// TestSignupPLCOutcomes has the PLC call end in every way it can.
func TestSignupPLCOutcomes(t *testing.T) {
	lost := func(accept, thenDown bool) func(*signupWorld) func(func()) *plcAnswer {
		return func(w *signupWorld) func(func()) *plcAnswer {
			return func(store func()) *plcAnswer {
				if accept {
					store()
				}
				w.plc.down = thenDown
				return &plcAnswer{lost: true}
			}
		}
	}
	status := func(code int, accept bool) func(*signupWorld) func(func()) *plcAnswer {
		return func(w *signupWorld) func(func()) *plcAnswer {
			return func(store func()) *plcAnswer {
				if accept {
					store()
				}
				return &plcAnswer{status: code}
			}
		}
	}
	for _, tc := range []struct {
		name   string
		onPost func(*signupWorld) func(func()) *plcAnswer
		// failure is what createAccount answers, "" if it succeeds.
		failure string
	}{
		{"accepted", func(*signupWorld) func(func()) *plcAnswer { return nil }, ""},
		{"refused", status(400, false), "400 injected"},
		{"server error", status(500, false), "502 injected"},
		{"server error, but accepted", status(502, true), ""},
		{"no answer", lost(false, false), "500 Internal Server Error"},
		{"no answer, but accepted", lost(true, false), ""},
		{"no answer, then down", lost(false, true), "500 Internal Server Error"},
		{"no answer, but accepted, then down", lost(true, true), "500 Internal Server Error"},
	} {
		for _, kind := range []string{"new", "agent"} {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				t.Parallel()
				w := newSignupWorld(t, signupDBs(t, "sqlite")(), kind)
				defer w.stopRelay()
				w.plc.onPost = tc.onPost(w)
				_, failure := w.signUp(context.Background(), nil)
				ok := tc.failure == ""
				if (failure == "") != ok || kind == "new" && failure != tc.failure {
					t.Errorf("answered %q, want %q", failure, tc.failure)
				}
				w.plc.onPost, w.plc.down = nil, false
				existing := w.check()
				if (existing != "") != ok {
					t.Errorf("account %q, want one: %t", existing, ok)
				}
				w.again(existing)
				if n := len(w.plc.logs); n != 1 {
					t.Errorf("%d DIDs were made, want the first one used", n)
				}
			})
		}
	}

	// The operation of an attempt that timed out reaches PLC only after the
	// next attempt has asked about it and sent it again.
	t.Run("accepted late", func(t *testing.T) {
		w := newSignupWorld(t, signupDBs(t, "sqlite")(), "new")
		defer w.stopRelay()
		w.plc.onPost = func(func()) *plcAnswer { return &plcAnswer{lost: true} }
		if _, failure := w.signUp(context.Background(), nil); failure == "" {
			t.Fatal("the first attempt succeeded")
		}
		w.plc.onPost = func(store func()) *plcAnswer {
			store() // the first attempt's
			return &plcAnswer{status: 400}
		}
		if _, failure := w.signUp(context.Background(), nil); failure != "" {
			t.Fatalf("the second attempt: %s", failure)
		}
		w.check()
	})

	t.Run("the client leaves during the call", func(t *testing.T) {
		w := newSignupWorld(t, signupDBs(t, "sqlite")(), "new")
		defer w.stopRelay()
		ctx, cancel := context.WithCancel(context.Background())
		w.plc.onPost = func(store func()) *plcAnswer { cancel(); store(); return nil }
		w.signUp(ctx, nil)
		existing := w.check()
		if existing == "" {
			t.Error("the signup stopped")
		}
		w.again(existing)
	})
}

// TestSignupOvertaken has something the account needs be taken while its DID
// is being published.
func TestSignupOvertaken(t *testing.T) {
	ctx := context.Background()
	take := map[string]func(w *signupWorld){
		signupHandleTaken: func(w *signupWorld) {
			if err := w.s.db.Exec(ctx, "INSERT INTO actors (did, handle) VALUES ('did:plc:other', ?)", nil, signupHandle).Error; err != nil {
				w.t.Error(err)
			}
		},
		signupEmailTaken: func(w *signupWorld) {
			if err := w.s.db.Create(ctx, &models.Repo{Did: "did:plc:other", Email: signupEmail}, nil).Error; err != nil {
				w.t.Error(err)
			}
		},
		signupInviteTaken: func(w *signupWorld) {
			if err := w.s.db.Exec(ctx, "UPDATE invite_codes SET remaining_use_count = 0", nil).Error; err != nil {
				w.t.Error(err)
			}
		},
	}
	eachBackend(t, func(t *testing.T, backend string) {
		next := signupDBs(t, backend)
		for want, do := range take {
			t.Run(want, func(t *testing.T) {
				w := newSignupWorld(t, next(), "new")
				defer w.stopRelay()
				w.plc.onPost = func(store func()) *plcAnswer { do(w); store(); return nil }
				if did, failure := w.signUp(ctx, nil); failure != want {
					t.Fatalf("answered %q %q, want %q", did, failure, want)
				}
				w.plc.onPost = nil
				if n := w.count("repos", "did <> 'did:plc:other'") + w.count("blocks", "true") + w.count("event_records", "true"); n != 0 {
					t.Errorf("%d rows of the refused account are left", n)
				}
				live := w.plc.live()
				if len(live) != 1 || w.count("pending_signups", "did = ?", live[0]) != 1 {
					t.Fatalf("the keys of %v are not stored", live)
				}
				if want == signupEmailTaken {
					// Another address: the same DID serves.
					did, failure := w.signUp(ctx, map[string]any{"email": "second@test.invalid"})
					if failure != "" || did != live[0] {
						t.Errorf("with another email: %q %q, want %s", did, failure, live[0])
					}
					return
				}
				if err := w.s.retirePendingSignups(ctx, time.Now().Add(2*pendingSignupTTL)); err != nil {
					t.Fatal(err)
				}
				if live := w.plc.live(); len(live) != 0 || w.count("pending_signups", "true") != 0 {
					t.Errorf("%v not retired", live)
				}
			})
		}
	})
}

// TestSignupResumesOnlyTheSameIdentity: a DID that stayed behind is used only
// for a request that would publish the same, and that nobody has changed.
func TestSignupResumesOnlyTheSameIdentity(t *testing.T) {
	ctx := context.Background()
	recovery, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	recoveryKey := recovery.PublicKey().DIDKey()
	for _, tc := range []struct {
		name          string
		first, second map[string]any
		tombstoned    bool
		same          bool
	}{
		{"same request", nil, nil, false, true},
		{"another email and password", nil, map[string]any{"email": "second@test.invalid", "password": "something-else"}, false, true},
		{"same recovery key", map[string]any{"recoveryKey": recoveryKey}, map[string]any{"recoveryKey": recoveryKey}, false, true},
		{"without its recovery key", map[string]any{"recoveryKey": recoveryKey}, nil, false, false},
		{"with a recovery key", nil, map[string]any{"recoveryKey": recoveryKey}, false, false},
		{"with an alias", nil, map[string]any{"alsoKnownAs": []string{"https://example.com/me"}}, false, false},
		{"changed in PLC", nil, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newSignupWorld(t, signupDBs(t, "sqlite")(), "new")
			defer w.stopRelay()
			w.plc.onPost = func(store func()) *plcAnswer { store(); w.plc.down = true; return &plcAnswer{lost: true} }
			if _, failure := w.signUp(ctx, tc.first); failure == "" {
				t.Fatal("the first attempt succeeded")
			}
			w.plc.onPost, w.plc.down = nil, false
			first := w.plc.live()[0]
			if tc.tombstoned {
				if err := w.s.plcClient.Tombstone(ctx, first, opCID(w.plc.logs[first][0])); err != nil {
					t.Fatal(err)
				}
			}
			did, failure := w.signUp(ctx, tc.second)
			if failure != "" {
				t.Fatal(failure)
			}
			if (did == first) != tc.same {
				t.Errorf("the first DID used again: %t, want %t", did == first, tc.same)
			}
			if err := w.s.retirePendingSignups(ctx, time.Now().Add(2*pendingSignupTTL)); err != nil {
				t.Fatal(err)
			}
			if live := w.plc.live(); len(live) != 1 || live[0] != did || w.count("pending_signups", "true") != 0 {
				t.Errorf("%v are published at the end, want only %s", live, did)
			}
		})
	}
}

// TestRetirePendingSignups: a signup is retired only when it is old enough
// and nobody is continuing it, and its keys go only once PLC has answered.
func TestRetirePendingSignups(t *testing.T) {
	ctx := context.Background()
	w := newSignupWorld(t, signupDBs(t, "sqlite")(), "new")
	defer w.stopRelay()
	w.plc.onPost = func(store func()) *plcAnswer { store(); w.plc.down = true; return &plcAnswer{lost: true} }
	if _, failure := w.signUp(ctx, nil); failure == "" {
		t.Fatal("the signup succeeded")
	}
	w.plc.onPost = nil
	later := time.Now().Add(pendingSignupTTL + time.Minute)
	kept := func(why string) {
		t.Helper()
		if len(w.plc.live()) != 1 || w.count("pending_signups", "true") != 1 {
			t.Fatalf("retired %s", why)
		}
	}
	if err := w.s.retirePendingSignups(ctx, later); err == nil {
		t.Error("no error with the PLC directory down")
	}
	kept("with the PLC directory down")
	w.plc.down = false
	if err := w.s.retirePendingSignups(ctx, time.Now()); err != nil {
		t.Error(err)
	}
	kept("too early")
	unlock, _ := w.s.handleLocks.tryLock(signupHandle)
	if err := w.s.retirePendingSignups(ctx, later); err != nil {
		t.Error(err)
	}
	kept("while a signup for the handle runs")
	unlock()

	// The tombstone's answer is lost: the keys stay, and the next run sees it
	// was accepted.
	w.plc.onPost = func(store func()) *plcAnswer { store(); return &plcAnswer{lost: true} }
	if err := w.s.retirePendingSignups(ctx, later); err == nil {
		t.Error("no error when the tombstone was not answered")
	}
	if w.count("pending_signups", "true") != 1 {
		t.Fatal("keys dropped before PLC answered")
	}
	w.plc.onPost = nil
	if err := w.s.retirePendingSignups(ctx, later); err != nil {
		t.Error(err)
	}
	if len(w.plc.live()) != 0 || w.count("pending_signups", "true") != 0 {
		t.Error("not retired")
	}

	// A DID with an account is never retired, whatever else is stored.
	did, failure := w.signUp(ctx, nil)
	if failure != "" {
		t.Fatal(failure)
	}
	op, _ := json.Marshal(w.plc.logs[did][0])
	if err := w.s.db.Create(ctx, &models.PendingSignup{Did: did, Handle: signupHandle, Operation: op}, nil).Error; err != nil {
		t.Fatal(err)
	}
	if err := w.s.retirePendingSignups(ctx, later); err == nil {
		t.Error("no error for an account with a pending signup")
	}
	if live := w.plc.live(); len(live) != 1 || live[0] != did {
		t.Fatal("an account's DID was retired")
	}
}

// TestRetirePendingSignupFromAnotherProcess: `cocoon create-agent` doesn't
// share the server's handle locks. A signup that it continues while the server
// retires old ones gets an account whose DID is live.
func TestRetirePendingSignupFromAnotherProcess(t *testing.T) {
	ctx := context.Background()
	eachBackend(t, func(t *testing.T, backend string) {
		next := signupDBs(t, backend)
		for _, continuedFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("continued first %t", continuedFirst), func(t *testing.T) {
				w := newSignupWorld(t, next(), "agent")
				defer w.stopRelay()
				w.plc.onPost = func(store func()) *plcAnswer { store(); w.plc.down = true; return &plcAnswer{lost: true} }
				if _, failure := w.signUp(ctx, nil); failure == "" {
					t.Fatal("the first attempt succeeded")
				}
				w.plc.onPost, w.plc.down = nil, false
				if err := w.s.db.Exec(ctx, "UPDATE pending_signups SET created_at = ?", nil, time.Now().Add(-2*pendingSignupTTL)).Error; err != nil {
					t.Fatal(err)
				}

				// Each goes on once PLC says the DID is as it was made. The
				// other one runs then, without the lock the first holds.
				var did, failure string
				signUp := func() { did, failure = w.signUp(ctx, nil) }
				retire := func() {
					if err := w.s.retirePendingSignups(ctx, time.Now()); err != nil {
						t.Error(err)
					}
				}
				first, second := retire, signUp
				if continuedFirst {
					first, second = signUp, retire
				}
				w.plc.onGet = func() {
					locks := w.s.handleLocks.held
					w.s.handleLocks.held = nil
					second()
					w.s.handleLocks.held = locks
				}
				first()
				if failure != "" {
					t.Fatal(failure)
				}
				if live := w.plc.live(); len(live) != 1 || live[0] != did || w.count("pending_signups", "true") != 0 {
					t.Errorf("live DIDs %v, want only %s", live, did)
				}
			})
		}
	})
}

// TestSignupConcurrent: signups that race for a handle, or for an invite's
// last use.
func TestSignupConcurrent(t *testing.T) {
	ctx := context.Background()
	eachBackend(t, func(t *testing.T, backend string) {
		next := signupDBs(t, backend)
		race := func(w *signupWorld, changes func(i int) map[string]any) map[string]int {
			var wg sync.WaitGroup
			var mu sync.Mutex
			got := map[string]int{}
			for i := range 6 {
				wg.Go(func() {
					_, failure := w.signUp(ctx, changes(i))
					mu.Lock()
					defer mu.Unlock()
					got[failure]++
				})
			}
			wg.Wait()
			return got
		}
		t.Run("handle", func(t *testing.T) {
			w := newSignupWorld(t, next(), "new")
			defer w.stopRelay()
			got := race(w, func(i int) map[string]any { return map[string]any{"email": fmt.Sprintf("n%d@test.invalid", i)} })
			if got[""] != 1 || got[signupHandleTaken] != 5 {
				t.Errorf("answers %v", got)
			}
			w.check()
			if n := len(w.plc.logs); n != 1 {
				t.Errorf("%d DIDs were made", n)
			}
			if n := len(w.s.handleLocks.held); n != 0 {
				t.Errorf("%d handle locks are left", n)
			}
		})
		t.Run("invite", func(t *testing.T) {
			w := newSignupWorld(t, next(), "new")
			defer w.stopRelay()
			if err := w.s.db.Exec(ctx, "UPDATE invite_codes SET remaining_use_count = 1", nil).Error; err != nil {
				t.Fatal(err)
			}
			got := race(w, func(i int) map[string]any {
				return map[string]any{"email": fmt.Sprintf("n%d@test.invalid", i), "handle": fmt.Sprintf("racer%d.pds.test", i)}
			})
			if got[""] != 1 || got[signupInviteTaken] != 5 {
				t.Errorf("answers %v", got)
			}
			if n := w.s.inviteRemaining(t, signupInvite); n != 0 {
				t.Errorf("%d uses remain", n)
			}
			if err := w.s.retirePendingSignups(ctx, time.Now().Add(2*pendingSignupTTL)); err != nil {
				t.Error(err)
			}
			if live := w.plc.live(); len(live) != 1 {
				t.Errorf("%d DIDs are published for one account", len(live))
			}
		})
	})
}

func TestKeyedLocks(t *testing.T) {
	var l keyedLocks
	unlock, err := l.lock(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := l.tryLock("a"); ok {
		t.Fatal("locked twice")
	}
	other, ok := l.tryLock("b")
	if !ok {
		t.Fatal("one key's lock holds up another's")
	}
	other()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := l.lock(ctx, "a"); err == nil {
		t.Fatal("locked twice")
	}
	waited := make(chan func())
	go func() {
		unlock, _ := l.lock(context.Background(), "a")
		waited <- unlock
	}()
	unlock()
	(<-waited)()
	if len(l.held) != 0 {
		t.Fatalf("%d locks are left", len(l.held))
	}
}

// An older version leaves app passwords behind when it deletes an account. They don't
// open the one that is made again with that DID, even before they are pruned, and the
// pruning takes no others.
func TestAppPasswordsOfAnEarlierAccount(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		const gone = "did:plc:goneaaaaaaaaaaaaaaaaaaaa"
		for _, did := range []string{acct.Did, broughtDid, gone} {
			addAppPassword(t, s, did, "app", false)
		}
		key, err := atcrypto.GenerateK256()
		if err != nil {
			t.Fatal(err)
		}
		in := &signup{handle: "back.pds.test", email: "back@test.invalid", passwordHash: "x", did: broughtDid, signingKey: key, kemKey: testBroughtKem()}
		if _, _, err := s.signUp(t.Context(), in); err != nil {
			t.Fatal(err)
		}
		if n := countRows(t, s, "SELECT COUNT(*) FROM app_passwords WHERE did = ?", broughtDid); n != 0 {
			t.Error("the new account has the app password of the earlier one")
		}
		if n, err := s.pruneLostAppPasswords(t.Context()); n != 1 || err != nil {
			t.Errorf("pruned %d, %v", n, err)
		}
		if n := countRows(t, s, "SELECT COUNT(*) FROM app_passwords WHERE did = ?", acct.Did); n != 1 || countRows(t, s, "SELECT COUNT(*) FROM app_passwords") != 1 {
			t.Error("the app password of an account that is there is gone, or another isn't")
		}
	})
}
