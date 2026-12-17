package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/models"
	"gitlab.com/yawning/secp256k1-voi/secec"
)

// raceCommit is one state of a repo, as the stream announced it.
type raceCommit struct {
	head repomodel.CID
	rev  string
	ops  []repomodel.RepoOp
	recs map[string]repomodel.CID // nil if the stream did not say
}

// raceAck is an acknowledged write.
type raceAck struct {
	DID, Head, Rev string
	Floor          string            // the newest rev acknowledged before it was sent
	Wrote          map[string]string // path to CID, "" if deleted
	Dedupes        bool              // older likes may be gone as well
}

// raceRead is what one read saw.
type raceRead struct {
	what  string
	floor string
	head  repomodel.CID            // the commit it named, or
	coll  string                   // the collection
	recs  map[string]repomodel.CID // and all its records
	path  string                   // or one record
	cid   repomodel.CID            // and its value, "" if absent
}

// raceAccount is an account many goroutines use at once.
type raceAccount struct {
	*mAccount
	// steady: active throughout, so each of its commits is on the stream.
	steady bool

	mu    sync.Mutex
	token string
	floor string
	acks  []raceAck
	reads []raceRead
}

func (a *raceAccount) since() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.floor
}

type racer struct {
	*world
	accts []*raceAccount
	fail  atomic.Pointer[string]
	stop  chan struct{}
	onAck func(raceAck)
	seed  uint64
	n     int
}

// goRun runs fn, keeping the first violation.
func (r *racer) goRun(wg *sync.WaitGroup, name string, fn func(rnd *mrand.Rand)) {
	h := uint64(14695981039346656037)
	for _, b := range []byte(name) {
		h = (h ^ uint64(b)) * 1099511628211
	}
	wg.Go(func() {
		if msg := r.try(func() { fn(mrand.New(mrand.NewPCG(r.seed, h))) }); msg != "" {
			msg = name + ": " + msg
			r.fail.CompareAndSwap(nil, &msg)
		}
	})
}

// call sends a request as a, renewing a session that a takedown ended.
func (r *racer) call(ctx context.Context, a *raceAccount, req request) *reply {
	a.mu.Lock()
	token := a.token
	a.mu.Unlock()
	req.auth = "Bearer " + token
	got := r.send(ctx, req)
	if got.code == 401 || got.error() == "ExpiredToken" || got.error() == "InvalidToken" {
		if repo, err := r.s.getRepoActorByDid(context.Background(), a.did); err == nil {
			if sess, err := r.s.createSession(context.Background(), &repo.Repo); err == nil {
				a.mu.Lock()
				a.token = sess.AccessToken
				a.mu.Unlock()
			}
		}
	}
	if got.code >= 500 || got.code != 200 && got.code != 499 && got.error() == "" {
		r.failf("%s answered %s", req.nsid, got)
	}
	return got
}

// writer sends n random writes to a.
func (r *racer) writer(rnd *mrand.Rand, a *raceAccount, n int) {
	// Operands come from a private copy that holds every blob and no record,
	// so they depend on the seed alone.
	shadow := &mAccount{did: a.did, blobs: map[repomodel.CID]*mBlob{}}
	for _, data := range modelBlobs() {
		shadow.blobs[repomodel.SumRawCID(data)] = &mBlob{data: data, mime: modelMimes[0]}
	}
	for range n {
		if r.fail.Load() != nil {
			return
		}
		if rnd.IntN(4) == 0 {
			r.call(context.Background(), a, request{method: "POST", nsid: "com.atproto.repo.uploadBlob", body: modelBlobs()[rnd.IntN(len(modelBlobs()))], mime: modelMimes[0]})
			continue
		}
		op := genOp(rnd, []string{"create", "put", "put", "delete", "batch", "batch"}[rnd.IntN(6)])
		op.Swap = 0
		for i := range op.Writes {
			op.Writes[i].BadKey, op.Writes[i].BadRef, op.Writes[i].Swap = 0, 0, 0
			op.Writes[i].Key = max(op.Writes[i].Key, -op.Writes[i].Key)
		}
		req, ws := r.writeRequest(shadow, op)
		ctx, cancel := context.WithCancel(context.Background())
		if a.steady && rnd.IntN(10) == 0 {
			time.AfterFunc(time.Duration(rnd.IntN(2000))*time.Microsecond, cancel)
		}
		floor := a.since()
		got := r.call(ctx, a, req)
		cancel()
		if got.code != 200 {
			continue
		}
		commit, _ := got.json["commit"].(map[string]any)
		if commit == nil {
			continue // it changed nothing
		}
		results := []any{got.json}
		if op.Kind == "batch" {
			results = got.json["results"].([]any)
		}
		for i, res := range results {
			if uri, _ := res.(map[string]any)["uri"].(string); ws[i].Auto {
				ws[i].rkey = uri[strings.LastIndex(uri, "/")+1:]
			}
		}
		ack := raceAck{DID: a.did, Head: commit["cid"].(string), Rev: commit["rev"].(string), Floor: floor, Wrote: map[string]string{}, Dedupes: op.dedupes(ws)}
		for _, w := range ws {
			ack.Wrote[w.path()] = ""
			if w.rec != nil {
				ack.Wrote[w.path()] = w.rec.cid.String()
			}
		}
		a.mu.Lock()
		a.acks = append(a.acks, ack)
		a.floor = max(a.floor, ack.Rev)
		a.mu.Unlock()
		if r.onAck != nil {
			r.onAck(ack)
		}
	}
}

const counterPath = "app.model.counter/self"

// count increments a counter record by compare-and-swap, as clients do, and
// returns how often it succeeded.
func (r *racer) count(a *raceAccount, who, n int) (won int) {
	for i := range n {
		got := r.call(context.Background(), a, request{method: "GET", nsid: "com.atproto.repo.getRecord", query: map[string][]string{
			"repo": {a.did}, "collection": {"app.model.counter"}, "rkey": {"self"},
		}})
		value, swap := 0, any(nil)
		if got.code == 200 {
			_, _ = fmt.Sscan(fmt.Sprint(got.json["value"].(map[string]any)["n"]), &value)
			swap = got.json["cid"]
		}
		got = r.call(context.Background(), a, request{method: "POST", nsid: "com.atproto.repo.putRecord", body: map[string]any{
			"repo": a.did, "collection": "app.model.counter", "rkey": "self", "swapRecord": swap,
			// by, because a put that changes nothing succeeds whatever it swaps.
			"record": map[string]any{"$type": "app.model.counter", "n": value + 1, "by": fmt.Sprintf("%d %d", who, i)},
		}})
		if got.code == 200 {
			won++
		} else if got.error() != "InvalidSwap" {
			r.failf("increment: %s", got)
		}
	}
	return won
}

// reader reads a until the writers are done. Each answer must be one
// consistent state, or a defined error.
func (r *racer) reader(rnd *mrand.Rand, a *raceAccount) {
	seen := ""
	for {
		select {
		case <-r.stop:
			return
		default:
		}
		if r.fail.Load() != nil {
			return
		}
		read := raceRead{floor: max(a.since(), seen)}
		coll := modelColls[rnd.IntN(len(modelColls))]
		keys := modelKeys()[coll]
		rkey := keys[rnd.IntN(len(keys))]
		get := func(nsid string, query ...string) *reply {
			got := r.get(nsid, query...)
			if got.code >= 500 || got.code != 200 && got.error() == "" {
				r.failf("%s answered %s", nsid, got)
			}
			return got
		}
		rooted := func(car *repomodel.CAR) *repomodel.Commit {
			if len(car.Roots) != 1 {
				r.failf("%d roots", len(car.Roots))
			}
			commit, err := repomodel.ParseCommit(car.Map()[car.Roots[0]], a.key)
			r.must(err, "served commit")
			read.head = car.Roots[0]
			if commit.Rev < read.floor {
				r.failf("served rev %s after %s was acknowledged or served", commit.Rev, read.floor)
			}
			seen = max(seen, commit.Rev)
			return commit
		}
		switch read.what = []string{"getRepo", "getRecord proof", "getLatestCommit", "listRecords", "getRecord", "getBlocks", "getBlob", "listBlobs"}[rnd.IntN(8)]; read.what {
		case "getRepo":
			got := get("com.atproto.sync.getRepo", "did", a.did)
			if got.code != 200 {
				continue
			}
			car, err := repomodel.ParseCAR(got.body)
			r.must(err, "getRepo")
			rooted(car)
			_, _, err = repomodel.VerifyRepo(car.Map(), car.Roots[0], a.key)
			r.must(err, "getRepo")
		case "getRecord proof":
			got := get("com.atproto.sync.getRecord", "did", a.did, "collection", coll, "rkey", rkey)
			if got.code != 200 {
				continue
			}
			car, err := repomodel.ParseCAR(got.body)
			r.must(err, "getRecord")
			commit := rooted(car)
			read.path = coll + "/" + rkey
			read.cid, _, err = repomodel.Lookup(car.Map(), commit.Data, read.path, nil)
			r.must(err, "getRecord")
		case "getLatestCommit":
			got := get("com.atproto.sync.getLatestCommit", "did", a.did)
			if got.code != 200 {
				continue
			}
			head, err := repomodel.ParseCID(got.json["cid"].(string))
			r.must(err, "getLatestCommit")
			read.head = head
			if rev := got.json["rev"].(string); rev < read.floor {
				r.failf("getLatestCommit says %s after %s was acknowledged or served", rev, read.floor)
			} else {
				seen = rev
			}
		case "listRecords":
			got := get("com.atproto.repo.listRecords", "repo", a.did, "collection", coll, "limit", "100")
			if got.code != 200 {
				continue
			}
			read.coll, read.recs = coll, map[string]repomodel.CID{}
			for _, v := range got.json["records"].([]any) {
				rec := v.(map[string]any)
				c, err := repomodel.ParseCID(rec["cid"].(string))
				r.must(err, "listRecords")
				read.recs[strings.TrimPrefix(rec["uri"].(string), "at://"+a.did+"/")] = c
			}
			if len(read.recs) == 100 {
				continue // there may be more
			}
		case "getRecord":
			got := get("com.atproto.repo.getRecord", "repo", a.did, "collection", coll, "rkey", rkey)
			if got.code != 200 && got.error() != "RecordNotFound" {
				continue
			}
			read.path = coll + "/" + rkey
			if got.code == 200 {
				var err error
				read.cid, err = repomodel.ParseCID(got.json["cid"].(string))
				r.must(err, "getRecord")
			}
		case "getBlocks":
			got := get("com.atproto.sync.getLatestCommit", "did", a.did)
			if got.code != 200 {
				continue
			}
			head := got.json["cid"].(string)
			if got = get("com.atproto.sync.getBlocks", "did", a.did, "cids", head); got.code != 200 {
				continue // a newer commit replaced it
			}
			car, err := repomodel.ParseCAR(got.body)
			r.must(err, "getBlocks")
			if len(car.Blocks) != 1 || car.Blocks[0].CID.String() != head {
				r.failf("getBlocks of %s sent %d blocks", head, len(car.Blocks))
			}
			continue
		case "getBlob":
			data := modelBlobs()[rnd.IntN(len(modelBlobs()))]
			got := get("com.atproto.sync.getBlob", "did", a.did, "cid", repomodel.SumRawCID(data).String())
			if got.code == 200 && !bytes.Equal(got.body, data) {
				r.failf("getBlob sent %d bytes of a blob of %d", len(got.body), len(data))
			}
			continue
		case "listBlobs":
			get("com.atproto.sync.listBlobs", "did", a.did)
			continue
		}
		a.mu.Lock()
		a.reads = append(a.reads, read)
		a.mu.Unlock()
	}
}

// follow is a relay that keeps reconnecting, each time at its own cursor,
// until it has seen seq last() after the writers are done.
func (r *racer) follow(rnd *mrand.Rand, url string, last *atomic.Int64) *repomodel.Consumer {
	c := repomodel.NewConsumer(func(did string) *secec.PublicKey { return r.keys[did] })
	for {
		conn, _, err := websocket.DefaultDialer.Dial(fmt.Sprintf("%s?cursor=%d", url, c.Cursor), nil)
		r.must(err, "dial")
		frames := rnd.IntN(12)
		for i := 0; ; i++ {
			if end := last.Load(); end != 0 && c.Cursor >= end {
				_ = conn.Close()
				return c
			} else if end == 0 && i > frames {
				break
			}
			_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			_, frame, err := conn.ReadMessage()
			if err != nil {
				var ne net.Error
				if !errors.As(err, &ne) || !ne.Timeout() {
					r.must(err, "read frame")
				}
				break // quiet: reconnect
			}
			e, err := repomodel.ParseFrame(frame)
			r.must(err, "parse frame")
			r.must(c.Apply(e), fmt.Sprintf("reconnecting consumer, frame %d after its cursor", i))
		}
		_ = conn.Close()
		if r.fail.Load() != nil {
			return c
		}
	}
}

// TestModelRaces runs writers, readers, imports, status changes, a deletion
// and reconnecting relays at once, over several accounts, and then checks
// that one order of the writes explains all that anyone was told.
func TestModelRaces(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		n := 3
		if backend == "postgres" {
			n = 1
		}
		runner := newSeqRunner(t, backend)
		for _, seed := range modelSeeds(t, n) {
			mdb, done := runner.open()
			if msg := race(t, mdb, seed); msg != "" {
				t.Errorf("%s\nrerun, though the interleaving varies: COCOON_MODEL_SEED=%d go test ./server -run 'TestModelRaces/%s' -count=20", msg, seed, backend)
			}
			done()
			if t.Failed() {
				return
			}
		}
	})
}

func race(t *testing.T, mdb *modelDB, seed uint64) (failure string) {
	defer fatalFailure(t)
	w := newWorld(t, mdb, 4)
	defer func() { w.stopEvts() }()
	r := &racer{world: w, stop: make(chan struct{}), seed: seed, n: 60}
	if mdb.backend == "postgres" {
		r.n = 25
	}
	for i, a := range w.accts {
		r.accts = append(r.accts, &raceAccount{mAccount: a, token: a.token, steady: i < 2})
	}
	// Hold some broadcasts back, so that a commit that does not wait its turn
	// overtakes them, and relays connect while events are stored but not yet
	// sent. Without this the windows are too short to be hit. Status changes
	// store several events at once, so they always wait.
	send := w.s.evtpersister.Broadcast
	w.s.evtpersister.Broadcast = func(e *firehose.Event) {
		if e.RepoAccount != nil || mrand.IntN(8) == 0 {
			time.Sleep(3 * time.Millisecond)
		}
		send(e)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: w.s.echo}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	url := "ws://" + ln.Addr().String() + "/xrpc/com.atproto.sync.subscribeRepos"

	if failure = w.try(func() { r.run(url) }); failure != "" {
		failure += "\nthe server's last errors:\n" + w.log.errors(8)
	}
	return failure
}

func (r *racer) run(url string) {
	var writers, others, relays sync.WaitGroup
	var last atomic.Int64
	var won atomic.Int64
	busy, busy2, toggled, leaving := r.accts[0], r.accts[1], r.accts[2], r.accts[3]

	consumers := make([]*repomodel.Consumer, 3)
	for i := range consumers {
		r.goRun(&relays, fmt.Sprintf("relay %d", i), func(rnd *mrand.Rand) { consumers[i] = r.follow(rnd, url, &last) })
	}
	for i := range 3 {
		r.goRun(&writers, fmt.Sprintf("writer %d", i), func(rnd *mrand.Rand) { r.writer(rnd, busy, r.n) })
		r.goRun(&writers, fmt.Sprintf("counter %d", i), func(*mrand.Rand) { won.Add(int64(r.count(busy, i, r.n/3))) })
	}
	r.goRun(&writers, "second account", func(rnd *mrand.Rand) { r.writer(rnd, busy2, r.n) })
	r.goRun(&writers, "toggled account", func(rnd *mrand.Rand) { r.writer(rnd, toggled, r.n) })
	r.goRun(&writers, "toggler", func(rnd *mrand.Rand) {
		down := false
		for range r.n / 4 {
			switch on := rnd.IntN(2) == 0; rnd.IntN(3) {
			case 0:
				// Not active again while taken down: lifting the takedown
				// would not announce writes made while deactivated, the
				// known gap in adminStatus.
				r.adminSet(toggled, "deactivated", on || down)
			case 1:
				r.adminSet(toggled, "takedown", on)
				down = on
			case 2:
				r.call(context.Background(), toggled, request{method: "POST", nsid: "com.atproto.server.deactivateAccount", body: map[string]any{}})
			}
			time.Sleep(time.Duration(rnd.IntN(3)) * time.Millisecond)
		}
	})
	r.adminSet(leaving, "deactivated", true)
	r.goRun(&writers, "leaving account", func(rnd *mrand.Rand) { r.writer(rnd, leaving, r.n*3/2) })
	r.goRun(&writers, "mover", func(rnd *mrand.Rand) { r.move(rnd, leaving) })
	for i, a := range r.accts {
		r.goRun(&others, fmt.Sprintf("reader %d", i), func(rnd *mrand.Rand) { r.reader(rnd, a) })
	}

	writers.Wait()
	close(r.stop)
	others.Wait()
	if r.fail.Load() == nil {
		// Leave the toggled account active, and its head announced.
		r.adminSet(toggled, "takedown", false)
		r.adminSet(toggled, "deactivated", true)
		r.adminSet(toggled, "deactivated", false)
	}
	last.Store(r.storedSeq())
	relays.Wait()
	if msg := r.fail.Load(); msg != nil {
		out := *msg
		for i, a := range r.accts {
			out = strings.ReplaceAll(out, a.did, []string{"<busy>", "<second>", "<toggled>", "<leaving>"}[i])
		}
		r.failf("%s", out)
	}

	history := r.history(leaving.did)
	r.settle(leaving.did)
	r.checkAll()
	for i, c := range consumers {
		for did, live := range r.live.Repos {
			got := c.Repos[did]
			if got == nil || got.Head != live.Head || got.Rev != live.Rev || got.Active != live.Active {
				r.failf("relay %d ends with %s at %+v, the repo is at %s %s", i, did, got, live.Rev, live.Head)
			}
			if got.Records != nil && !maps.Equal(got.Records, live.Records) {
				r.failf("relay %d ends with other records of %s", i, did)
			}
		}
		if c.Repos[leaving.did] != nil {
			r.failf("relay %d was not told that %s is gone", i, leaving.did)
		}
	}
	for _, a := range []*raceAccount{busy, busy2} {
		r.explain(a, history[a.did])
	}
	if c := busy.recs[counterPath]; won.Load() == 0 || c == nil || c.value["n"] != won.Load() {
		r.failf("%d increments succeeded, the counter says %v", won.Load(), c)
	}
}

func (r *racer) adminSet(a *raceAccount, field string, applied bool) {
	got := r.admin(a.did, map[string]any{field: map[string]any{"applied": applied}})
	if got.code != 200 {
		r.failf("admin %s=%t: %s", field, applied, got)
	}
}

// move imports repos into a, activates it, and deletes it, all while others
// write to it.
func (r *racer) move(rnd *mrand.Rand, a *raceAccount) {
	ctx := context.Background()
	for range 4 {
		shadow := &mAccount{did: a.did, priv: a.priv, blobs: map[repomodel.CID]*mBlob{}}
		car, _ := r.importCAR(shadow, mOp{A: 1, Seed: rnd.Uint64()})
		if got := r.call(ctx, a, request{method: "POST", nsid: "com.atproto.repo.importRepo", body: car, mime: "application/vnd.ipld.car"}); got.code != 200 && got.error() != "InvalidSwap" {
			r.failf("import: %s", got)
		}
		time.Sleep(time.Duration(rnd.IntN(4)) * time.Millisecond)
	}
	r.adminSet(a, "deactivated", false)
	time.Sleep(time.Duration(rnd.IntN(20)) * time.Millisecond)
	r.must(r.s.db.Exec(ctx, "UPDATE repos SET account_delete_code = ?, account_delete_code_expires_at = ? WHERE did = ?", nil, "CODE", time.Now().UTC().Add(time.Hour), a.did).Error, "set code")
	got := r.send(ctx, request{method: "POST", nsid: "com.atproto.server.deleteAccount", body: map[string]any{"did": a.did, "password": a.password, "token": "CODE"}})
	if got.code != 200 {
		r.failf("delete account: %s", got)
	}
}

// history runs the live consumer over all that was broadcast, and returns
// every state of every repo.
func (r *racer) history(gone string) map[string][]raceCommit {
	out := map[string][]raceCommit{}
	for did, rep := range r.live.Repos {
		out[did] = []raceCommit{{head: rep.Head, rev: rep.Rev, recs: maps.Clone(rep.Records)}}
	}
	r.collect()
	for _, evt := range r.pending {
		e := r.receive(evt)
		if rep := r.live.Repos[e.DID]; rep != nil && (e.Type == "#commit" || e.Type == "#sync") {
			out[e.DID] = append(out[e.DID], raceCommit{head: rep.Head, rev: rep.Rev, ops: observed(e).ops, recs: maps.Clone(rep.Records)})
		}
	}
	r.pending = nil
	// The deleted account's events go, except the one saying so.
	tombstone := int64(0)
	for seq, frame := range r.frames {
		if e, err := repomodel.ParseFrame(frame); err == nil && e.DID == gone {
			tombstone = max(tombstone, seq)
		}
	}
	r.forgetFrames(func(e *repomodel.Event) bool { return e.DID == gone && e.Seq != tombstone })
	r.checkStored(0)
	return out
}

// settle makes the model what the stream says the repos are now, so that
// checkAll compares the database with that.
func (w *world) settle(gone string) {
	w.accts = slices.DeleteFunc(w.accts, func(a *mAccount) bool { return a.did == gone })
	for _, a := range w.accts {
		rep := w.live.Repos[a.did]
		a.root, a.rev = rep.Head, rep.Rev
		if rep.Records == nil {
			car, err := repomodel.ParseCAR(w.get("com.atproto.sync.getRepo", "did", a.did).body)
			w.must(err, "getRepo")
			w.must(w.live.Resync(a.did, car), "resync")
		}
		a.recs, a.blobs = map[string]*mRecord{}, map[repomodel.CID]*mBlob{}
		for path, c := range rep.Records {
			v, err := repomodel.DecodeCBOR(rep.Blocks[c])
			w.must(err, "decode record")
			a.recs[path] = newMRecord(v.(map[string]any))
		}
		stored := map[repomodel.CID]models.Blob{}
		var rows []models.Blob
		w.must(w.mdb.gdb.Find(&rows, "did = ?", a.did).Error, "load blobs")
		for _, b := range rows {
			stored[repomodel.CID(b.Cid)] = b
		}
		// Unreferenced uploads may remain, also ones a batch named and then
		// dropped, which count as tethered. Every referenced blob must.
		for _, data := range modelBlobs() {
			c := repomodel.SumRawCID(data)
			if row, ok := stored[c]; ok || a.refCount(c) > 0 {
				a.blobs[c] = &mBlob{data: data, mime: modelMimes[0], untethered: row.Untethered && a.refCount(c) == 0}
			}
		}
	}
}

// explainAcks checks acknowledged writes of one account against its history:
// each is one commit on the stream, after all acknowledged before it was
// sent, and wrote what was asked and nothing else.
func explainAcks(w *world, acks []raceAck, history []raceCommit) {
	heads := map[string]int{}
	for i, c := range history {
		heads[c.head.String()] = i
	}
	claimed := map[string]bool{}
	for _, ack := range acks {
		i, ok := heads[ack.Head]
		if !ok {
			w.failf("commit %s was acknowledged, but is not on the stream", ack.Head)
		}
		if claimed[ack.Head] {
			w.failf("commit %s was acknowledged to two requests", ack.Head)
		}
		claimed[ack.Head] = true
		c := history[i]
		if c.rev != ack.Rev || ack.Rev <= ack.Floor {
			w.failf("acknowledged rev %s, on the stream %s, after %s", ack.Rev, c.rev, ack.Floor)
		}
		for path, cid := range ack.Wrote {
			if got := c.recs[path]; got != "" && got.String() != cid || got == "" && cid != "" {
				w.failf("rev %s was acknowledged as writing %s = %s, it has %s", c.rev, path, cid, got)
			}
		}
		for _, op := range c.ops {
			older := ack.Dedupes && op.Action == "delete" && strings.HasPrefix(op.Path, likeColl+"/")
			if _, ok := ack.Wrote[op.Path]; !ok && !older {
				w.failf("rev %s also changed %s", c.rev, op.Path)
			}
		}
	}
}

// explain checks every answer about a against its history.
func (r *racer) explain(a *raceAccount, history []raceCommit) {
	at := map[repomodel.CID]int{}
	for i, c := range history {
		at[c.head] = i
	}
	explainAcks(r.world, a.acks, history)
	if len(a.acks) == 0 || len(a.reads) == 0 {
		r.failf("%d writes and %d reads of %s: nothing was tested", len(a.acks), len(a.reads), a.did)
	}
	for _, read := range a.reads {
		fits := func(c raceCommit) bool {
			if c.rev < read.floor {
				return false
			}
			if read.path != "" && c.recs[read.path] != read.cid {
				return false
			}
			if read.recs != nil {
				in := maps.Clone(c.recs)
				maps.DeleteFunc(in, func(path string, _ repomodel.CID) bool { return !strings.HasPrefix(path, read.coll+"/") })
				return maps.Equal(in, read.recs)
			}
			return true
		}
		if read.head != "" {
			if i, ok := at[read.head]; !ok {
				r.failf("%s served commit %s, which was never announced", read.what, read.head)
			} else if !fits(history[i]) {
				r.failf("%s served %+v, not what commit %s holds", read.what, read, read.head)
			}
		} else if !slices.ContainsFunc(history, fits) {
			r.failf("%s served %+v, which no commit since %s holds", read.what, read, read.floor)
		}
	}
}
