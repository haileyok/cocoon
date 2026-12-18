package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"gitlab.com/yawning/secp256k1-voi/secec"
	"golang.org/x/crypto/bcrypt"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// world is one server under test together with its model.
type world struct {
	compareCommits bool                         // with wholeCommit's; needs that nothing runs beside a write
	garbage        map[string]map[cbor.CID]bool // blocks without a link that a repair left, by account
	log            serverLog
	t              *testing.T
	mdb            *modelDB
	plc            *fakePLC
	s              *Server

	accts   []*mAccount
	deleted map[string]bool
	keys    map[string]*secec.PublicKey
	names   int // accounts made, for unique handles

	evts      <-chan *firehose.Event
	stopEvts  func()
	pending   []*firehose.Event     // received, not yet checked
	live      *repomodel.Consumer   // every event, as broadcast
	snapshots []*repomodel.Consumer // consumers that disconnected earlier
	frames    map[int64][]byte      // every broadcast frame still retained
	lastSeq   int64
	// resyncs, when set, lets a consumer fetch a repo after a #sync.
	resyncs bool
	// intercept, when set, answers the operations' requests.
	intercept func(request) *reply
	stmts     []string // of the last interrupted operation
}

// modelFailure is a property violation. The runners recover it, to shrink
// the sequence that led there.
type modelFailure string

func (w *world) failf(format string, args ...any) { panic(modelFailure(fmt.Sprintf(format, args...))) }

func (w *world) must(err error, what string) {
	if err != nil {
		w.failf("%s: %v", what, err)
	}
}

// newWorld starts a server on mdb, which must be migrated and empty.
func newWorld(t *testing.T, mdb *modelDB, accounts int) *world {
	defer fatalFailure(t)
	w := &world{
		t: t, mdb: mdb, plc: &fakePLC{ops: map[string]map[string]any{}}, deleted: map[string]bool{},
		keys: map[string]*secec.PublicKey{}, frames: map[int64][]byte{}, resyncs: true,
	}
	w.live = repomodel.NewConsumer(func(did string) *secec.PublicKey { return w.keys[did] })
	w.start()
	for range accounts {
		w.addAccount("")
	}
	w.checkAll()
	return w
}

// serverLog keeps the newest of what the server logs.
type serverLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *serverLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, string(p))
	l.lines = l.lines[max(0, len(l.lines)-200):]
	return len(p), nil
}

// errors returns the last n errors logged.
func (l *serverLog) errors(n int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	errs := slices.DeleteFunc(slices.Clone(l.lines), func(s string) bool { return !strings.Contains(s, "level=ERROR") })
	return strings.Join(errs[max(0, len(errs)-n):], "")
}

// start builds the server as New and Serve do, less the listeners.
func (w *world) start() {
	w.build()
	s := w.s
	w.must(s.indexOlderWrites(context.Background()), "index what an older version wrote")
	w.must(s.closeUnfinishedImports(context.Background()), "close unfinished imports")
	w.must(s.migratePublicBlobIndexes(context.Background()), "migrate public blob indexes")
	w.must(s.settleImports(context.Background()), "settle imports")
	var err error
	w.evts, w.stopEvts, err = s.evtman.Subscribe(context.Background(), "model", nil, nil)
	w.must(err, "subscribe")
}

func (w *world) build() {
	jwk, kid, err := derivePublicJWK(modelServerKey(), "")
	w.must(err, "derive jwk")
	s := &Server{
		db: w.mdb.wrap(), logger: slog.New(slog.NewTextHandler(&w.log, nil)), privateKey: modelServerKey(), publicJwk: jwk, publicKid: kid,
		config: &config{
			Version: "test", Did: testDid, Hostname: testHostname, AdminPassword: "admin-test-password",
			SessionCookieKey: "cocoon-test-session", // no FallbackProxy: the model has no AppView
		},
	}
	s.repoman = NewRepoMan(s)
	s.evtpersister, err = NewDbPersister(w.mdb.gdb, time.Hour)
	w.must(err, "new persister")
	s.evtman = firehose.NewEventManager(s.evtpersister)
	cli := &http.Client{Transport: w.plc}
	s.plcClient, err = plc.NewClient(&plc.ClientArgs{H: cli, Service: "https://plc.test", PdsHostname: testHostname, RotationKey: modelRotationKey()})
	w.must(err, "new plc client")
	noTXT := func(context.Context, string) ([]string, error) { return nil, errors.New("no DNS in tests") }
	s.passport = identity.NewPassport(cli, identity.NewMemCache(100), identity.WithPlcURL("https://plc.test"), identity.WithTXTLookup(noTXT))
	attachOauthProvider(w.t, s)
	s.echo = echo.New()
	s.echo.Validator = newTestValidator()
	s.addRoutes()
	w.s = s
}

// restart replaces the server process, keeping the database.
func (w *world) restart() {
	w.stopEvts()
	w.start()
}

func modelRotationKey() []byte { return bytes.Repeat([]byte{7}, 32) }

// addAccount creates an account with createAccount's effects, less its
// bcrypt cost. did re-creates a deleted one.
func (w *world) addAccount(did string) *mAccount {
	ctx := context.Background()
	w.names++
	a := &mAccount{
		did: did, handle: fmt.Sprintf("user%d.pds.test", w.names), password: "hunter2-hunter2",
		recs: map[string]*mRecord{}, blobs: map[repomodel.CID]*mBlob{},
	}
	if did == "" {
		a.did = "did:plc:" + strings.ToLower(helpers.RandomVarchar(24))
	}
	k, err := atcrypto.GenerateK256()
	w.must(err, "generate key")
	kem, err := atcrypto.GenerateP256()
	w.must(err, "generate key")
	hash, err := bcrypt.GenerateFromPassword([]byte(a.password), bcrypt.MinCost)
	w.must(err, "bcrypt")
	repo := models.Repo{
		Did: a.did, CreatedAt: time.Now(), Email: a.handle + "@test.invalid", Password: string(hash),
		SigningKey: k.Bytes(), KemKey: kem.Bytes(), SessionVersion: initialSessionVersion(),
	}
	w.must(w.s.db.Create(ctx, &repo, nil).Error, "insert repo")
	w.must(w.s.db.Create(ctx, &models.Actor{Did: a.did, Handle: a.handle}, nil).Error, "insert actor")
	root, rev, err := w.s.initializeGenesisRepo(ctx, a.did, repo.SigningKey)
	w.must(err, "genesis")
	w.must(w.s.db.Exec(ctx, "UPDATE repos SET written_rev = rev WHERE did = ?", nil, a.did).Error, "mark as written by this version")
	w.adopt(a, repo.SigningKey)
	w.plc.mu.Lock()
	w.plc.ops[a.did] = map[string]any{
		"verificationMethods": map[string]any{"atproto": k.PublicKey().DIDKey(), "atproto_kem": kem.PublicKey().DIDKey()},
		"rotationKeys":        []string{w.rotationDID()}, "alsoKnownAs": []string{"at://" + a.handle},
		"services": map[string]any{"atproto_pds": map[string]string{"type": "AtprotoPersonalDataServer", "endpoint": "https://" + testHostname}},
	}
	w.plc.mu.Unlock()
	_ = w.s.evtman.AddEvent(ctx, identityEvent(a.did, a.handle))
	_ = w.s.evtman.AddEvent(ctx, &firehose.Event{RepoAccount: &comatproto.SyncSubscribeRepos_Account{
		DID: a.did, Active: true, Time: httpclient.FormatISO8601(time.Now()),
	}})
	w.must(w.s.emitRepoSync(ctx, a.did, rev, root), "announce repo")
	w.expectEvents(creationEvents(a.did))
	w.login(a)
	w.syncHead(a)
	return a
}

func creationEvents(did string) []mEvent {
	return []mEvent{{typ: "#identity", did: did}, {typ: "#account", did: did}, {typ: "#sync", did: did}}
}

func (w *world) rotationDID() string {
	d, err := w.s.plcClient.RotationKeyDID()
	w.must(err, "rotation key")
	return d
}

// adopt adds a to the model, with the account key the server signs with.
func (w *world) adopt(a *mAccount, signingKey []byte) {
	priv, err := secec.NewPrivateKey(signingKey)
	w.must(err, "parse signing key")
	a.priv, a.key = priv, priv.PublicKey()
	w.keys[a.did] = a.key
	w.accts = append(w.accts, a)
	delete(w.deleted, a.did)
}

// login gives a a fresh session.
func (w *world) login(a *mAccount) {
	repo, err := w.s.getRepoActorByDid(context.Background(), a.did)
	w.must(err, "load account")
	sess, err := w.s.createSession(context.Background(), &repo.Repo)
	w.must(err, "create session")
	a.token = sess.AccessToken
}

// reply is an HTTP answer.
type reply struct {
	code int
	body []byte
	json map[string]any // nil unless the body is a JSON object
}

func (r *reply) error() string { s, _ := r.json["error"].(string); return s }
func (r *reply) String() string {
	return fmt.Sprintf("%d %s", r.code, r.body[:min(len(r.body), 300)])
}

// request is an HTTP request to the server's own routes.
type request struct {
	method, nsid string
	query        url.Values
	body         any // []byte is sent as is
	mime         string
	auth         string
}

func (w *world) do(ctx context.Context, r request) *reply {
	if w.intercept != nil {
		return w.intercept(r)
	}
	return w.send(ctx, r)
}

func (w *world) send(ctx context.Context, r request) *reply {
	target := "/xrpc/" + r.nsid
	if r.query != nil {
		target += "?" + r.query.Encode()
	}
	var body []byte
	mime := r.mime
	switch b := r.body.(type) {
	case nil:
	case []byte:
		body = b
	default:
		var err error
		if body, err = json.Marshal(b); err != nil {
			panic(err)
		}
		mime = "application/json"
	}
	req := httptest.NewRequest(r.method, target, bytes.NewReader(body)).WithContext(ctx)
	if r.body != nil {
		// As over HTTP, also for an empty body.
		req.Header.Set("Content-Length", fmt.Sprint(len(body)))
	}
	if mime != "" {
		req.Header.Set("Content-Type", mime)
	}
	if r.auth != "" {
		req.Header.Set("Authorization", r.auth)
	}
	rec := httptest.NewRecorder()
	w.s.echo.ServeHTTP(rec, req)
	out := &reply{code: rec.Code, body: rec.Body.Bytes()}
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		d := json.NewDecoder(bytes.NewReader(out.body))
		d.UseNumber()
		_ = d.Decode(&out.json)
	}
	return out
}

func (w *world) get(nsid string, query ...string) *reply {
	q := url.Values{}
	for i := 0; i < len(query); i += 2 {
		q.Add(query[i], query[i+1])
	}
	return w.send(context.Background(), request{method: "GET", nsid: nsid, query: q})
}

const adminAuth = "Basic YWRtaW46YWRtaW4tdGVzdC1wYXNzd29yZA==" // admin:admin-test-password

// collect takes every event broadcast so far off the stream. Events are
// broadcast before the request that made them returns.
func (w *world) collect() {
	evts, err := eventsSoFar(w.s, w.evts)
	w.must(err, "read the event stream")
	w.pending = append(w.pending, evts...)
}

// eventsSoFar takes every event broadcast so far off a live stream of s. They are
// all before one that is broadcast now, an #identity, which filters in tests let
// through. It isn't stored, so a stream with a cursor gets it only once it has
// joined the live one, and until then it is sent again.
func eventsSoFar(s *Server, stream <-chan *firehose.Event) (evts []*firehose.Event, err error) {
	const marker = "did:plc:marker"
	did := marker + strconv.FormatInt(markers.Add(1), 10)
	again := time.NewTicker(100 * time.Millisecond)
	defer again.Stop()
	end := time.After(10 * time.Second)
	for {
		s.evtpersister.Broadcast(&firehose.Event{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: did}})
		for waiting := true; waiting; {
			select {
			case evt, ok := <-stream:
				switch {
				case !ok:
					return evts, errors.New("it ended")
				case evt.Error != nil:
					return evts, errors.New(evt.Error.Error)
				case evt.RepoIdentity != nil && evt.RepoIdentity.DID == did:
					return evts, nil
				case evt.RepoIdentity != nil && strings.HasPrefix(evt.RepoIdentity.DID, marker):
					continue // of an earlier call
				}
				evts, end = append(evts, evt), time.After(10*time.Second)
			case <-again.C:
				waiting = false
			case <-end:
				return evts, errors.New("it hangs")
			}
		}
	}
}

var markers atomic.Int64

// drain runs every event broadcast so far through the live consumer, and
// checks that each is stored exactly as it was sent.
func (w *world) drain() []*repomodel.Event {
	since := w.lastSeq
	w.collect()
	var out []*repomodel.Event
	for _, evt := range w.pending {
		out = append(out, w.receive(evt))
	}
	w.pending = nil
	w.checkStored(since)
	return out
}

// modelState is a copy of the model, to go back to.
type modelState struct {
	accts   []*mAccount
	deleted map[string]bool
	live    *repomodel.Consumer
	frames  map[int64][]byte
	lastSeq int64
	pending []*firehose.Event
}

func (w *world) save() modelState {
	st := modelState{
		deleted: maps.Clone(w.deleted), live: w.live.Clone(), frames: maps.Clone(w.frames), lastSeq: w.lastSeq, pending: slices.Clone(w.pending),
	}
	for _, a := range w.accts {
		c := *a
		c.recs, c.blobs = maps.Clone(a.recs), map[repomodel.CID]*mBlob{}
		for k, b := range a.blobs {
			b := *b
			c.blobs[k] = &b
		}
		st.accts = append(st.accts, &c)
	}
	return st
}

// restore goes back to st, which stays usable.
func (w *world) restore(st modelState) {
	w.accts, w.deleted, w.live, w.frames, w.lastSeq, w.pending = st.accts, st.deleted, st.live, st.frames, st.lastSeq, st.pending
	c := w.save()
	w.accts, w.deleted, w.live, w.frames, w.pending = c.accts, c.deleted, c.live, c.frames, c.pending
}

// Defer fatalFailure around checks made outside try: one that fails then fails
// its test, and does not stop the process and the tests still to run.
func fatalFailure(t *testing.T) {
	if p := recover(); p != nil {
		f, ok := p.(modelFailure)
		if !ok {
			panic(p)
		}
		t.Helper()
		t.Fatal(string(f))
	}
}

// try runs fn and returns the violation it finds, or "".
func (w *world) try(fn func()) (failure string) {
	defer func() {
		if p := recover(); p != nil {
			f, ok := p.(modelFailure)
			if !ok {
				panic(p)
			}
			failure = string(f)
		}
	}()
	fn()
	return ""
}

func frameOf(evt *firehose.Event) ([]byte, error) {
	if evt.Preserialized != nil {
		return evt.Preserialized, nil
	}
	return evt.AppendFrame(nil)
}

func (w *world) receive(evt *firehose.Event) *repomodel.Event {
	frame, err := frameOf(evt)
	w.must(err, "encode frame")
	e, err := repomodel.ParseFrame(frame)
	w.must(err, "parse frame")
	w.must(w.live.Apply(e), "live consumer")
	w.frames[e.Seq] = bytes.Clone(frame)
	w.lastSeq = e.Seq
	return e
}

// checkStored compares the stored events after seq since with the broadcast
// ones.
func (w *world) checkStored(since int64) {
	stored := map[int64][]byte{}
	w.must(w.s.evtpersister.Playback(context.Background(), since, func(evt *firehose.Event) error {
		frame, err := frameOf(evt)
		stored[evt.Sequence()] = frame
		return err
	}), "playback")
	for seq, frame := range stored {
		if sent, ok := w.frames[seq]; !ok {
			w.failf("event %d is stored but was never broadcast", seq)
		} else if !bytes.Equal(sent, frame) {
			w.failf("event %d is stored differently from what was broadcast", seq)
		}
	}
	for seq := range w.frames {
		if seq > since && stored[seq] == nil {
			w.failf("event %d was broadcast but is not stored", seq)
		}
	}
}

// expectEvents drains the stream and compares it with want.
func (w *world) expectEvents(want []mEvent) {
	evts := w.drain()
	got := make([]mEvent, len(evts))
	for i, e := range evts {
		got[i] = observed(e)
	}
	if len(got) != len(want) {
		w.failf("events: got %v, want %v", got, want)
	}
	for i := range got {
		if !reflect.DeepEqual(got[i], want[i]) {
			w.failf("event %d of %d: got %v, want %v", i+1, len(got), got[i], want[i])
		}
	}
}

// syncHead takes a's head from the database. It must be a newer commit.
func (w *world) syncHead(a *mAccount) {
	var repo models.Repo
	w.must(w.mdb.gdb.First(&repo, "did = ?", a.did).Error, "load repo")
	root, err := repomodel.CIDFromBytes(repo.Root)
	w.must(err, "stored root")
	if repo.Rev <= a.rev && repomodel.ValidTID(a.rev) {
		w.failf("%s: rev went from %s to %s", a.did, a.rev, repo.Rev)
	}
	a.root, a.rev = root, repo.Rev
}

// rows runs a query, for the checks.
func (w *world) rows(query string, args []any, scan func(scan func(...any) error) error) {
	rows, err := w.mdb.gdb.Raw(query, args...).Rows()
	w.must(err, query)
	defer rows.Close()
	for rows.Next() {
		w.must(scan(rows.Scan), query)
	}
	w.must(rows.Err(), query)
}

// checkAll checks the whole database against the model.
func (w *world) checkAll() {
	// Every write of this version says so, or the next start looks at it again.
	w.rows("SELECT did FROM repos WHERE "+writtenByOlder, nil, func(scan func(...any) error) error {
		var did string
		err := scan(&did)
		w.failf("%s counts as written by an older version", did)
		return err
	})
	for _, a := range w.accts {
		w.checkAccount(a)
	}
	// Nothing outlives a deleted account, except its tombstone event.
	known := map[string]bool{}
	for _, a := range w.accts {
		known[a.did] = true
	}
	for _, table := range []string{"repos", "actors", "blocks", "records", "blobs", "public_blob_refs", "public_blob_indices", "tokens", "refresh_tokens", "sessions", "session_refresh_tokens", "app_passwords", "account_deletions WHERE NOT events_only", "unfinished_imports"} {
		w.rows("SELECT DISTINCT did FROM "+table, nil, func(scan func(...any) error) error {
			var did string
			if err := scan(&did); err != nil {
				return err
			}
			if !known[did] {
				w.failf("%s has rows of %s, which has no account", table, did)
			}
			return nil
		})
	}
	w.rows("SELECT COUNT(*) FROM blob_parts WHERE blob_id NOT IN (SELECT id FROM blobs)", nil, func(scan func(...any) error) error {
		var n int
		if err := scan(&n); err != nil {
			return err
		}
		if n > 0 {
			w.failf("%d blob parts belong to no blob", n)
		}
		return nil
	})
}

// checkAccount compares everything stored for a, and what the server and the
// live consumer hold of it, with the model.
func (w *world) checkAccount(a *mAccount) {
	w.checkRepo(a)
	w.checkBlobs(a)
	w.checkRepeats(a)

	r := w.live.Repos[a.did]
	if r == nil {
		w.failf("the consumer does not know %s", a.did)
	}
	if r.Active != a.active() || r.Status != a.status() {
		w.failf("%s: the consumer has active=%t %q, want %t %q", a.did, r.Active, r.Status, a.active(), a.status())
	}
	if !a.active() || a.broken || a.silent {
		return // the repo may be ahead of the stream
	}
	if r.Head != a.root || r.Rev != a.rev {
		w.failf("%s: the consumer is at %s %s, the repo at %s %s", a.did, r.Rev, r.Head, a.rev, a.root)
	}
	if r.Records == nil && w.resyncs {
		car, err := repomodel.ParseCAR(w.get("com.atproto.sync.getRepo", "did", a.did).body)
		w.must(err, "getRepo")
		if a.leftovers {
			return
		}
		w.must(w.live.Resync(a.did, car), "resync")
	}
	if r.Records != nil && !maps.Equal(r.Records, a.cids()) {
		w.failf("%s: the consumer's records differ: %v", a.did, netOps(a.cids(), r.Records))
	}
}

// storedBlocks reads a's blocks.
func (w *world) storedBlocks(did string) repomodel.Blocks {
	blocks := repomodel.Blocks{}
	rows, err := allBlocks(w.mdb.gdb, did)
	w.must(err, "load blocks")
	for _, b := range rows {
		id, err := repomodel.CIDFromBytes(b.Cid)
		w.must(err, "parse a block's CID")
		if !id.Matches(b.Value) {
			w.failf("block %s does not match its CID", id)
		}
		blocks[id] = b.Value
	}
	return blocks
}

func (w *world) checkRepo(a *mAccount) {
	var repo models.Repo
	w.must(w.mdb.gdb.First(&repo, "did = ?", a.did).Error, "load repo")
	if repomodel.CID(repo.Root) != a.root || repo.Rev != a.rev {
		w.failf("%s: stored head %s %s, want %s %s", a.did, repo.Rev, repomodel.CID(repo.Root), a.rev, a.root)
	}
	if repo.Deactivated != a.deactivated || (repo.TakedownRef != nil) != a.takendown {
		w.failf("%s: stored deactivated=%t takedown=%v, want %t %t", a.did, repo.Deactivated, repo.TakedownRef, a.deactivated, a.takendown)
	}

	// The records table is the model's map.
	seen := 0
	w.rows("SELECT nsid, rkey, cid, value, backlink FROM records WHERE did = ?", []any{a.did}, func(scan func(...any) error) error {
		var nsid, rkey, c string
		var value []byte
		var backlink sql.NullInt64
		if err := scan(&nsid, &rkey, &c, &value, &backlink); err != nil {
			return err
		}
		seen++
		want := a.recs[nsid+"/"+rkey]
		if want == nil {
			return fmt.Errorf("records has %s/%s, which is not in the model", nsid, rkey)
		}
		if c != want.cid.String() || !bytes.Equal(value, want.cbor) {
			return fmt.Errorf("records has %s at %s/%s, want %s", c, nsid, rkey, want.cid)
		}
		if backlink != want.backlink(a.did) {
			return fmt.Errorf("%s/%s has backlink %v, want %v", nsid, rkey, backlink, want.backlink(a.did))
		}
		return nil
	})
	if seen != len(a.recs) {
		w.failf("%s: records has %d rows, want %d", a.did, seen, len(a.recs))
	}

	// The blocks are exactly the canonical repo of that map.
	if a.broken {
		return
	}
	// getRepo's since goes by the blocks' revs, so none may be from after the
	// head, and the head is from its own. (The blocks of a new account's first
	// commit have revs of their own, and what plant leaves behind has any.)
	if len(a.recs) > 0 {
		late, head := 0, ""
		rows, err := allBlocks(w.mdb.gdb, a.did)
		w.must(err, "load blocks")
		for _, b := range rows {
			if b.Rev > a.rev {
				late++
			}
			if string(b.Cid) == string(a.root) {
				head = b.Rev
			}
		}
		if late > 0 && !a.leftovers || head != a.rev {
			w.failf("%s: %d blocks are from after the head, and the commit has rev %q, want %s", a.did, late, head, a.rev)
		}
	}
	blocks := w.storedBlocks(a.did)
	if a.leftovers {
		_, _, reachable, err := repomodel.LoadRepo(blocks, a.root, a.key)
		w.must(err, a.did+": stored repo")
		maps.DeleteFunc(blocks, func(c repomodel.CID, _ []byte) bool { return !reachable[c] })
	}
	commit, records, err := repomodel.VerifyRepo(blocks, a.root, a.key)
	w.must(err, a.did+": stored repo")
	if !maps.Equal(records, a.cids()) {
		w.failf("%s: the tree's records differ from the model: %v", a.did, netOps(a.cids(), records))
	}
	if commit.DID != a.did || commit.Rev != a.rev {
		w.failf("%s: the commit is for %s at %s, want rev %s", a.did, commit.DID, commit.Rev, a.rev)
	}
	w.checkSince(a)
}

// checkSince keeps a copy of the repo as a client would, with getRepo's since,
// and checks that the copy is whole.
func (w *world) checkSince(a *mAccount) {
	if a.copied.checkedAt == a.rev {
		return
	}
	a.copied.checkedAt = a.rev
	query := url.Values{"did": {a.did}}
	if a.copied.blocks != nil {
		query.Set("since", a.copied.rev)
	}
	got := w.send(context.Background(), request{method: "GET", nsid: "com.atproto.sync.getRepo", query: query, auth: adminAuth})
	if got.code != 200 {
		w.failf("%s: getRepo %s: %s", a.did, query, got)
	}
	car, err := repomodel.ParseCAR(got.body)
	w.must(err, "getRepo")
	blocks := car.Map()
	for c, data := range a.copied.blocks {
		blocks[c] = data
	}
	_, records, _, err := repomodel.LoadRepo(blocks, a.root, a.key)
	w.must(err, a.did+": a client's copy from "+a.copied.rev)
	if !maps.Equal(records, a.cids()) {
		w.failf("%s: a client's copy from %s has other records: %v", a.did, a.copied.rev, netOps(a.cids(), records))
	}
	// Some copies are kept for a few commits.
	if a.copied.blocks == nil || car.Blocks[0].Data[len(car.Blocks[0].Data)-1]%4 == 0 {
		a.copied.rev, a.copied.blocks = a.rev, blocks
	}
}

func (w *world) checkBlobs(a *mAccount) {
	type ref struct{ path, cid string }
	got, want := map[ref]int{}, map[ref]int{}
	for p, r := range a.recs {
		for _, c := range r.blobs {
			want[ref{p, c.String()}] = 1
		}
	}
	w.rows("SELECT nsid, rkey, blob_cid FROM public_blob_refs WHERE did = ?", []any{a.did}, func(scan func(...any) error) error {
		var nsid, rkey, c string
		err := scan(&nsid, &rkey, &c)
		got[ref{nsid + "/" + rkey, c}]++
		return err
	})
	if !maps.Equal(got, want) {
		w.failf("%s: public_blob_refs is %v, want %v", a.did, got, want)
	}

	var index []models.PublicBlobIndex
	w.must(w.mdb.gdb.Find(&index, "did = ?", a.did).Error, "load blob index")
	if len(index) > 0 && (!index[0].Complete || index[0].Rev != a.rev && !a.indexBehind) {
		w.failf("%s: the blob index is at %s (complete=%t), the repo at %s", a.did, index[0].Rev, index[0].Complete, a.rev)
	}

	parts := map[uint][]byte{}
	w.rows("SELECT p.blob_id, p.data FROM blob_parts p JOIN blobs b ON b.id = p.blob_id WHERE b.did = ? ORDER BY p.blob_id, p.idx", []any{a.did}, func(scan func(...any) error) error {
		var id uint
		var data []byte
		err := scan(&id, &data)
		parts[id] = append(parts[id], data...)
		return err
	})
	var blobs []models.Blob
	w.must(w.mdb.gdb.Find(&blobs, "did = ?", a.did).Error, "load blobs")
	if len(blobs) != len(a.blobs) {
		w.failf("%s: %d blobs stored, want %d", a.did, len(blobs), len(a.blobs))
	}
	for _, b := range blobs {
		c := repomodel.CID(b.Cid)
		m := a.blobs[c]
		switch {
		case m == nil:
			w.failf("%s: blob %s is stored, the model freed it", a.did, c)
		case !bytes.Equal(parts[b.ID], m.data):
			w.failf("%s: blob %s holds %d bytes, want %d", a.did, c, len(parts[b.ID]), len(m.data))
		case b.RefCount != a.refCount(c):
			w.failf("%s: blob %s has ref_count %d, want %d", a.did, c, b.RefCount, a.refCount(c))
		case b.Untethered != m.untethered:
			w.failf("%s: blob %s untethered=%t, want %t", a.did, c, b.Untethered, m.untethered)
		case b.MimeType == nil || *b.MimeType != m.mime || b.Size == nil || *b.Size != int64(len(m.data)):
			w.failf("%s: blob %s recorded as %v %v, want %s %d", a.did, c, b.MimeType, b.Size, m.mime, len(m.data))
		}
	}
}

// checkRepeats checks that repeated_records has exactly the records that several
// keys hold, if the repo's next write will go by it.
func (w *world) checkRepeats(a *mAccount) {
	var repo models.Repo
	w.must(w.mdb.gdb.First(&repo, "did = ?", a.did).Error, "load the account")
	if repo.CheckedRev != repo.Rev {
		return // the next write reads the whole tree
	}
	if a.broken {
		w.failf("%s: a tree that needs repair counts as checked", a.did)
	}
	want := map[string]int64{}
	for _, r := range a.recs {
		want[r.cid.String()]++
	}
	maps.DeleteFunc(want, func(_ string, n int64) bool { return n < 2 })
	got := w.repeats(a.did)
	w.addRowLinks(a.did, got)
	if !maps.Equal(got, want) && !a.leftovers {
		w.failf("%s: repeated_records has %v, want %v", a.did, got, want)
	}
}

func (w *world) repeats(did string) map[string]int64 {
	var rows []models.RepeatedRecord
	w.must(w.mdb.gdb.Find(&rows, "did = ?", did).Error, "load repeated_records")
	counts := map[string]int64{}
	for _, r := range rows {
		counts[repomodel.CID(r.Cid).String()] = r.Links
	}
	return counts
}

// snapshot keeps a consumer that stops reading here.
func (w *world) snapshot() { w.snapshots = append(w.snapshots, w.live.Clone()) }

// checkReplays reconnects every earlier consumer at its own cursor. Each
// must end where the live one is.
func (w *world) checkReplays() {
	w.checkStored(0)
	seqs := slices.Sorted(maps.Keys(w.frames))
	for _, c := range w.snapshots {
		c := c.Clone()
		from := c.Cursor
		w.must(w.s.evtpersister.Playback(context.Background(), from, func(evt *firehose.Event) error {
			frame, err := frameOf(evt)
			if err != nil {
				return err
			}
			e, err := repomodel.ParseFrame(frame)
			if err != nil {
				return err
			}
			return c.Apply(e)
		}), fmt.Sprintf("consumer reconnecting at %d of %v", from, seqs))
		for did, live := range w.live.Repos {
			r := c.Repos[did]
			if r == nil || r.Head != live.Head || r.Rev != live.Rev || r.Active != live.Active || r.Status != live.Status {
				w.failf("a consumer reconnecting at %d ends with %s at %+v, the live one at %+v", from, did, r, live)
			}
			if r.Records != nil && live.Records != nil && !maps.Equal(r.Records, live.Records) {
				w.failf("a consumer reconnecting at %d ends with other records of %s", from, did)
			}
		}
		if len(c.Repos) != len(w.live.Repos) {
			w.failf("a consumer reconnecting at %d knows %d accounts, the live one %d", from, len(c.Repos), len(w.live.Repos))
		}
	}
}
