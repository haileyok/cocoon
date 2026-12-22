package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	mrand "math/rand/v2"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/repomodel"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/gt"
)

// TestModelSequences runs random operation sequences and checks the whole
// state after each operation. A failing sequence is shrunk and printed.
func TestModelSequences(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		seeds := modelSeeds(t, map[string]int{"sqlite": 24, "postgres": 8}[backend])
		runner := newSeqRunner(t, backend)
		counts := map[string]int{}
		for _, seed := range seeds {
			r := modelRand(seed)
			ops := genOps(r, 30+r.IntN(50))
			if msg := runner.run(ops, seed, counts); msg != "" {
				small := shrinkOps(ops, func(ops []mOp) bool { return runner.run(ops, seed, nil) != "" })
				t.Fatalf("seed %d: %s\nshrunk to %d of %d operations:\n%s\nwhich gives: %s\nrerun: COCOON_MODEL_SEED=%d go test ./server -run '%s'",
					seed, msg, len(small), len(ops), opLines(small), runner.run(small, seed, nil), seed, t.Name())
			}
		}
		t.Logf("%d sequences: %v", len(seeds), counts)
		// A run that never reaches the interesting states proves nothing.
		reached := []string{"commit", "noop", "refused", "repair", "import", "gc", "replay", "inactive-commit", "blob-freed", "account-deleted", "like-replaced",
			"repeat-written", "repeat-kept", "dropped-in-batch", "dropped-in-batch-kept", "older-write", "checked-again"}
		if backend == "sqlite" {
			reached = append(reached, "pack", "write-packed", "import-packed", "gc-packed")
		}
		for _, k := range reached {
			if counts[k] == 0 && len(seeds) >= 24 {
				t.Errorf("no sequence reached %q: %v", k, counts)
			}
		}
	})
}

func opLines(ops []mOp) string {
	var b strings.Builder
	for _, op := range ops {
		fmt.Fprintf(&b, "  %s\n", op)
	}
	return b.String()
}

// seqRunner runs sequences, each on an empty database.
type seqRunner struct {
	t       *testing.T
	backend string
	pg      *modelDB
}

func newSeqRunner(t *testing.T, backend string) *seqRunner {
	r := &seqRunner{t: t, backend: backend}
	if backend == "postgres" {
		pg, err := newModelPostgres(t)
		if err != nil {
			t.Fatal(err)
		}
		r.pg = pg
	}
	return r
}

// open returns an empty database, and a function to call when done with it.
func (r *seqRunner) open() (*modelDB, func()) {
	if r.pg != nil {
		if err := r.pg.empty(); err != nil {
			r.t.Fatal(err)
		}
		return r.pg, func() {}
	}
	mdb, err := newModelSQLite(r.t.TempDir())
	if err != nil {
		r.t.Fatal(err)
	}
	return mdb, mdb.close
}

// run runs ops on a new world and returns the first violation, or "".
func (r *seqRunner) run(ops []mOp, seed uint64, counts map[string]int) (failure string) {
	mdb, done := r.open()
	defer done()
	step := -1
	defer func() {
		if p := recover(); p != nil {
			f, ok := p.(modelFailure)
			if !ok {
				panic(p)
			}
			at := "at the start"
			if step >= 0 && step < len(ops) {
				at = fmt.Sprintf("after operation %d (%s)", step+1, ops[step])
			} else if step >= len(ops) {
				at = "at the end"
			}
			failure = at + ": " + string(f)
		}
	}()
	w := newWorld(r.t, mdb, 1+int(seed%3))
	defer func() { w.stopEvts() }()
	w.compareCommits = true
	if counts == nil {
		counts = map[string]int{}
	}
	w.snapshot()
	for i, op := range ops {
		step = i
		w.apply(op, counts)
		if i%7 == 3 {
			w.snapshot()
		}
	}
	step = len(ops)
	w.checkAll()
	w.checkReplays()
	counts["replay"] += len(w.snapshots)
	// What the next process makes of the same database.
	w.restart()
	for i := range w.accts {
		w.apply(mOp{Kind: "put", Acct: i, Writes: []mWrite{{Action: "put", Key: i, Val: 5}}}, map[string]int{})
	}
	w.checkAll()
	return ""
}

// shrinkOps removes operations, then writes within them, for as long as the
// sequence still fails.
func shrinkOps(ops []mOp, fails func([]mOp) bool) []mOp {
	budget := 400
	try := func(c []mOp) bool { budget--; return budget > 0 && fails(c) }
	for size := (len(ops) + 1) / 2; size > 0 && budget > 0; {
		removed := false
		for i := 0; i < len(ops); {
			c := slices.Concat(ops[:i], ops[min(i+size, len(ops)):])
			if try(c) {
				ops, removed = c, true
			} else {
				i += size
			}
		}
		if !removed || size > 1 {
			if size == 1 {
				break
			}
			size /= 2
		}
	}
	for i := range ops {
		for j := 0; j < len(ops[i].Writes) && len(ops[i].Writes) > 1; {
			c := slices.Clone(ops)
			c[i].Writes = slices.Concat(ops[i].Writes[:j], ops[i].Writes[j+1:])
			if try(c) {
				ops = c
			} else {
				j++
			}
		}
		for j := range ops[i].Writes {
			for _, simpler := range []func(*mWrite){
				func(w *mWrite) { w.Blobs = nil }, func(w *mWrite) { w.Val = 0 }, func(w *mWrite) { w.Swap = 0 }, func(w *mWrite) { w.Auto = false },
			} {
				c := slices.Clone(ops)
				c[i].Writes = slices.Clone(ops[i].Writes)
				simpler(&c[i].Writes[j])
				if !reflect.DeepEqual(c[i].Writes[j], ops[i].Writes[j]) && try(c) {
					ops = c
				}
			}
		}
	}
	return ops
}

func identityEvent(did, handle string) *firehose.Event {
	return &firehose.Event{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{
		DID: did, Handle: gt.Some(handle), Time: httpclient.FormatISO8601(time.Now()),
	}}
}

// apply runs one operation through the server and the model and checks the
// account it touched.
func (w *world) apply(op mOp, counts map[string]int) {
	switch op.Kind { // operations on no account
	case "new-account":
		if len(w.accts) < 4 {
			did := ""
			if op.B%2 == 0 && len(w.deleted) > 0 {
				did = slices.Sorted(maps.Keys(w.deleted))[0]
			}
			w.checkAccount(w.addAccount(did))
		}
		return
	case "restart":
		w.restart()
		for _, a := range w.accts {
			a.indexBehind = false
			w.checkAccount(a)
		}
		return
	case "prune":
		w.prune()
		return
	case "check-repos":
		w.checkRepos(counts)
		return
	case "unpack":
		w.unpack()
		for _, a := range w.accts {
			w.checkAccount(a)
		}
		return
	}
	if len(w.accts) == 0 {
		return
	}
	a := w.accts[op.Acct%len(w.accts)]
	if counts != nil && w.packed(a.did) {
		counts[op.Kind+"-packed"]++
		switch op.Kind {
		case "create", "put", "delete", "batch":
			counts["write-packed"]++
		}
	}
	switch op.Kind {
	case "create", "put", "delete", "batch":
		w.write(context.Background(), a, op, counts)
	case "older-write":
		w.olderWrite(a, op, counts)
	case "upload":
		w.upload(a, op)
	case "read":
		w.read(a, op)
	case "deactivate", "activate":
		w.setActive(a, op.Kind == "activate")
	case "takedown", "untakedown":
		w.adminStatus(a, map[string]any{"takedown": map[string]any{"applied": op.Kind == "takedown"}}, func() { a.takendown = op.Kind == "takedown" })
		if a.token == "" && !a.takendown {
			w.login(a)
		}
	case "admin-deactivate", "admin-activate":
		w.adminStatus(a, map[string]any{"deactivated": map[string]any{"applied": op.Kind == "admin-deactivate"}}, func() { a.deactivated = op.Kind == "admin-deactivate" })
	case "import":
		w.importRepo(a, op, counts)
	case "bad-import":
		w.badImport(a, op)
	case "break-tree":
		w.breakTree(a)
	case "gc":
		w.gc(a, counts)
	case "pack":
		w.pack(a, op, counts)
	case "recommit":
		w.recommit(a)
	case "delete-account":
		w.deleteAccount(a, counts)
		return
	default:
		panic("unknown operation " + op.Kind)
	}
	w.checkAccount(a)
}

// session sends r as account a.
func (w *world) session(ctx context.Context, a *mAccount, r request) *reply {
	r.auth = "Bearer " + a.token
	return w.do(ctx, r)
}

// writeRequest builds the request for op and resolves its writes.
func (w *world) writeRequest(a *mAccount, op mOp) (request, []resolvedWrite) {
	ws := make([]resolvedWrite, len(op.Writes))
	for i, wr := range op.Writes {
		ws[i] = a.resolve(wr)
	}
	body := map[string]any{"repo": a.did}
	switch op.Swap {
	case 1:
		body["swapCommit"] = a.root.String()
	case 2:
		body["swapCommit"] = repomodel.SumCID([]byte("a stale head")).String()
	}
	if op.Kind == "batch" {
		var writes []any
		for _, rw := range ws {
			item := map[string]any{"$type": "com.atproto.repo.applyWrites#" + rw.Action, "collection": rw.coll}
			if !rw.Auto {
				item["rkey"] = rw.rkey
			}
			if rw.rec != nil {
				item["value"] = lexJSON(rw.rec.value)
			}
			writes = append(writes, item)
		}
		body["writes"] = writes
		if !op.validates(ws) {
			body["validate"] = false
		}
		return request{method: "POST", nsid: "com.atproto.repo.applyWrites", body: body}, ws
	}
	rw := ws[0]
	body["collection"] = rw.coll
	if !rw.Auto {
		body["rkey"] = rw.rkey
	}
	if rw.rec != nil {
		body["record"] = lexJSON(rw.rec.value)
		if !op.validates(ws) {
			body["validate"] = false
		}
	}
	if rw.swapSet {
		body["swapRecord"] = rw.swap
	}
	nsid := map[string]string{"create": "createRecord", "put": "putRecord", "delete": "deleteRecord"}[op.Kind]
	return request{method: "POST", nsid: "com.atproto.repo." + nsid, body: body}, ws
}

// placeholders names the keys the server will choose, until it has.
func placeholders(ws []resolvedWrite) []resolvedWrite {
	ws = slices.Clone(ws)
	for i := range ws {
		if ws[i].Auto && ws[i].BadKey == 0 {
			ws[i].rkey = fmt.Sprintf("\x00auto%d", i)
		}
	}
	return ws
}

func (w *world) write(ctx context.Context, a *mAccount, op mOp, counts map[string]int) {
	req, ws := w.writeRequest(a, op)
	want := a.evalWrites(op, placeholders(ws))
	var compare *commitCheck
	if w.compareCommits {
		compare = w.beforeCommit(a)
	}
	got := w.session(ctx, a, req)
	if a.takendown {
		if got.code/100 != 4 {
			w.failf("write to a taken-down account: %s", got)
		}
		w.expectEvents(nil)
		return
	}
	if len(want.errs) > 0 {
		if got.code != 400 || !slices.Contains(want.errs, got.error()) {
			w.failf("got %s, want 400 %v", got, want.errs)
		}
		w.expectEvents(nil)
		counts["refused"]++
		return
	}
	if got.code != 200 {
		w.failf("got %s, want success", got)
	}
	w.accept(a, ws, op, got, counts)
	compare.check(a, ws, counts)
}

// accept applies a successful write to the model and checks the answer.
func (w *world) accept(a *mAccount, ws []resolvedWrite, op mOp, got *reply, counts map[string]int) {
	results := []any{got.json}
	if op.Kind == "batch" {
		results = got.json["results"].([]any)
	}
	if len(results) != len(ws) {
		w.failf("%d results for %d writes", len(results), len(ws))
	}
	for i, v := range results {
		res := v.(map[string]any)
		uri, _ := res["uri"].(string)
		if ws[i].Auto && ws[i].BadKey == 0 {
			prefix := "at://" + a.did + "/" + ws[i].coll + "/"
			ws[i].rkey = strings.TrimPrefix(uri, prefix)
			if !strings.HasPrefix(uri, prefix) || !repomodel.ValidTID(ws[i].rkey) {
				w.failf("chose uri %q", uri)
			}
		}
		if ws[i].Action == "delete" {
			continue
		}
		if c, _ := res["cid"].(string); uri != "at://"+a.did+"/"+ws[i].path() || c != ws[i].rec.cid.String() {
			w.failf("result %d is %v, want %s %s", i, res, ws[i].path(), ws[i].rec.cid)
		}
	}
	want := a.evalWrites(op, ws)
	commit, _ := got.json["commit"].(map[string]any)
	if want.noop {
		if commit != nil {
			w.failf("a write that changes nothing answered commit %v", commit)
		}
		w.expectEvents(nil)
		counts["noop"]++
		return
	}
	if commit == nil {
		w.failf("no commit in %s", got)
	}
	if op.dedupes(ws) && len(want.after) <= len(a.recs) {
		counts["like-replaced"]++
	}
	if len(want.blobs) < len(a.blobs) {
		counts["blob-freed"]++
	}
	a.recs, a.blobs = want.after, want.blobs
	if a.broken {
		a.broken, a.leftovers = false, true
		counts["repair"]++
	}
	w.syncHead(a)
	if commit["cid"] != a.root.String() || commit["rev"] != a.rev {
		w.failf("answered commit %v, stored %s %s", commit, a.rev, a.root)
	}
	w.expectEvents(want.events)
	if a.active() {
		a.silent = false
		counts["commit"]++
	} else {
		a.silent = true
		counts["inactive-commit"]++
	}
}

func (w *world) upload(a *mAccount, op mOp) {
	data := modelBlobs()[op.A%len(modelBlobs())]
	mime := modelMimes[op.B%len(modelMimes)]
	got := w.session(context.Background(), a, request{method: "POST", nsid: "com.atproto.repo.uploadBlob", body: data, mime: mime})
	w.expectEvents(nil)
	if a.takendown {
		if got.code/100 != 4 {
			w.failf("upload to a taken-down account: %s", got)
		}
		return
	}
	if got.code != 200 {
		w.failf("upload: %s", got)
	}
	c := repomodel.SumRawCID(data)
	b := a.blobs[c]
	if b == nil {
		b = &mBlob{data: data, mime: mime, untethered: a.refCount(c) == 0}
		a.blobs[c] = b
	} else {
		if b.untethered && b.mime == "application/octet-stream" {
			b.mime = mime
		}
		if a.refCount(c) > 0 {
			b.untethered = false
		}
	}
	// Until a record names the blob, the answer is the type that the first one
	// has to declare. After that it is this upload's, as in the reference.
	if b.untethered {
		mime = b.mime
	}
	want := map[string]any{"$type": "blob", "ref": map[string]any{"$link": c.String()}, "mimeType": mime, "size": json.Number(fmt.Sprint(len(data)))}
	if !reflect.DeepEqual(got.json["blob"], want) {
		w.failf("upload answered %v, want %v", got.json["blob"], want)
	}
}

func (w *world) setActive(a *mAccount, active bool) {
	nsid, body := "com.atproto.server.deactivateAccount", any(map[string]any{})
	if active {
		nsid, body = "com.atproto.server.activateAccount", nil // it takes none
	}
	got := w.session(context.Background(), a, request{method: "POST", nsid: nsid, body: body})
	if a.takendown {
		if got.code/100 != 4 {
			w.failf("%s of a taken-down account with an ended session: %s", nsid, got)
		}
		w.expectEvents(nil)
		return
	}
	if got.code != 200 {
		w.failf("%s: %s", nsid, got)
	}
	a.deactivated = !active
	want := []mEvent{{typ: "#account", did: a.did, status: a.status()}}
	if active {
		want = creationEvents(a.did)
		want[0], want[1] = want[1], want[0]
		a.silent = false
	}
	w.expectEvents(want)
}

// admin sends an updateSubjectStatus request about did.
func (w *world) admin(did string, change map[string]any) *reply {
	change["subject"] = map[string]any{"$type": "com.atproto.admin.defs#repoRef", "did": did}
	return w.do(context.Background(), request{method: "POST", nsid: "com.atproto.admin.updateSubjectStatus", body: change, auth: adminAuth})
}

func (w *world) adminStatus(a *mAccount, change map[string]any, apply func()) {
	got := w.admin(a.did, change)
	if got.code != 200 {
		w.failf("updateSubjectStatus: %s", got)
	}
	apply()
	if a.takendown {
		a.token = ""
	}
	want := []mEvent{{typ: "#account", did: a.did, status: a.status()}}
	if d, ok := change["deactivated"].(map[string]any); ok && d["applied"] == false && a.active() {
		// The repo may have changed while the account was inactive, so its
		// head has to be announced, as activateAccount does.
		want = append(want, creationEvents(a.did)[0], mEvent{typ: "#sync", did: a.did})
		a.silent = false
	}
	w.expectEvents(want)
	if a.active() && a.silent {
		// Known gap: deactivate, write locally, take down, reactivate by
		// admin, lift the takedown. As in the reference, lifting a takedown
		// sends #account alone, so nothing announces the local writes.
		root, err := cbor.ParseCIDBytes([]byte(a.root))
		w.must(err, "parse root")
		w.must(w.s.emitRepoSync(context.Background(), a.did, a.rev, root), "announce head")
		w.expectEvents([]mEvent{{typ: "#sync", did: a.did}})
		a.silent = false
	}
}

// importCAR builds a repo as another server would export it.
func (w *world) importCAR(a *mAccount, op mOp) (car []byte, recs map[string]*mRecord) {
	r := mrand.New(mrand.NewPCG(op.Seed, 1))
	recs = map[string]*mRecord{}
	for range r.IntN(40) {
		rw := a.resolve(genWrite(r, "create"))
		if rw.BadKey > 0 || rw.Auto {
			continue
		}
		recs[rw.path()] = rw.rec
	}
	if op.A%3 == 0 { // what the account has already
		maps.Copy(recs, a.recs)
	}
	root, blocks := repomodel.BuildTree((&mAccount{recs: recs}).cids())
	rev := repomodel.TID(uint64(time.Now().UnixMicro())-uint64(op.B)*1000, 1)
	head, commit, err := repomodel.SignCommit(a.did, rev, root, a.priv)
	w.must(err, "sign import")
	list := []repomodel.Block{{CID: head, Data: commit}}
	for _, r := range recs {
		blocks[r.cid] = r.cbor
	}
	for _, c := range slices.Sorted(maps.Keys(blocks)) {
		list = append(list, repomodel.Block{CID: c, Data: blocks[c]})
		if op.A%4 == 0 { // a CAR may repeat a block
			list = append(list, repomodel.Block{CID: c, Data: blocks[c]})
		}
	}
	return repomodel.WriteCAR([]repomodel.CID{head}, list), recs
}

func (w *world) importRepo(a *mAccount, op mOp, counts map[string]int) {
	if a.takendown {
		return
	}
	if a.active() {
		// Import, as in the reference, sends no event: it is for an account
		// that is still moving in.
		w.setActive(a, false)
	}
	car, recs := w.importCAR(a, op)
	got := w.session(context.Background(), a, importRequest(car))
	if got.code != 200 {
		w.failf("import: %s", got)
	}
	w.imported(a, recs)
	counts["import"]++
}

func importRequest(car []byte) request {
	return request{method: "POST", nsid: "com.atproto.repo.importRepo", body: car, mime: "application/vnd.ipld.car"}
}

// imported is what a successful import of recs does to a.
func (w *world) imported(a *mAccount, recs map[string]*mRecord) {
	a.recs = recs
	for c, b := range a.blobs {
		if a.refCount(c) > 0 {
			b.untethered = false
		}
	}
	a.broken, a.silent = false, true
	a.leftovers = false
	w.syncHead(a)
	w.expectEvents(nil)
}

func (w *world) badImport(a *mAccount, op mOp) {
	if a.takendown {
		return
	}
	car, _ := w.importCAR(a, op)
	switch op.B % 4 {
	case 0:
		// The last byte begins another block: the CAR may repeat blocks, and lacks
		// nothing if it is cut before such a one.
		n := len(car) * (op.A % 100) / 100
		car = append(car[:n:n], 0xff)
	case 1:
		car[len(car)-1-op.A%20] ^= 1
	case 2: // another account's repo
		other := *a
		other.did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
		car, _ = w.importCAR(&other, op)
	case 3: // a commit naming a tree the CAR lacks
		head, commit, err := repomodel.SignCommit(a.did, a.rev, repomodel.SumCID([]byte("no tree")), a.priv)
		w.must(err, "sign")
		car = repomodel.WriteCAR([]repomodel.CID{head}, []repomodel.Block{{CID: head, Data: commit}})
	}
	got := w.session(context.Background(), a, request{method: "POST", nsid: "com.atproto.repo.importRepo", body: car, mime: "application/vnd.ipld.car"})
	if got.code != 400 {
		w.failf("bad import %d: %s", op.B%4, got)
	}
	w.expectEvents(nil)
}

// plant replaces a's stored commit, as an older server would have left it: its
// blocks have the time they were written, here by a clock that is behind.
func (w *world) plant(a *mAccount, rev string, data repomodel.CID, nodes repomodel.Blocks) {
	head, commit, err := repomodel.SignCommit(a.did, rev, data, a.priv)
	w.must(err, "sign")
	ctx := context.Background()
	w.unpack() // or no older version may run
	exec := func(query string, args ...any) { w.must(w.mdb.wrap().Exec(ctx, query, nil, args...).Error, query) }
	for c, data := range nodes {
		exec("INSERT INTO blocks (did, cid, rev, value) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING", a.did, []byte(c), "3222222222222", data)
	}
	exec("INSERT INTO blocks (did, cid, rev, value) VALUES (?, ?, ?, ?)", a.did, []byte(head), "3222222222222", commit)
	exec("DELETE FROM blocks WHERE did = ? AND cid = ?", a.did, []byte(a.root))
	exec("UPDATE repos SET root = ?, rev = ? WHERE did = ?", []byte(head), rev, a.did)
	exec("UPDATE public_blob_indices SET rev = ? WHERE did = ?", rev, a.did)
	a.root, a.rev, a.silent = head, rev, true
	w.restart()
}

// breakTree leaves the tree as cocoon's old MST code did after deleting the
// highest key: the root kept above the layers that still hold entries.
func (w *world) breakTree(a *mAccount) {
	if a.broken || len(a.recs) == 0 {
		return
	}
	root, _ := repomodel.BuildTree(a.cids())
	nodes := repomodel.Blocks{}
	for range 2 {
		node := repomodel.EncodeCBOR(map[string]any{"e": []any{}, "l": root})
		root = repomodel.SumCID(node)
		nodes[root] = node
	}
	a.broken = true
	w.plant(a, nextRev(a.rev), root, nodes)
}

// nextRev is a rev after prev, and not before now.
func nextRev(prev string) string {
	micros := uint64(time.Now().UnixMicro())
	if repomodel.ValidTID(prev) {
		micros = max(micros, repomodel.TIDMicros(prev)+1)
	}
	return repomodel.TID(micros, 3)
}

// gc runs the offline block collection, as `cocoon repo-gc --confirm` does.
func (w *world) gc(a *mAccount, counts map[string]int) {
	res, err := RunRepoGcMigration(context.Background(), w.mdb.gdb, RepoGcOptions{Dids: []string{a.did}, Logger: discardLogger()})
	w.must(err, "gc")
	w.must(res[0].Err, "gc")
	if !a.leftovers && res[0].RemovedBlocks != 0 {
		w.failf("gc found %d blocks the head does not reach", res[0].RemovedBlocks)
	}
	a.leftovers = false
	w.expectEvents(nil)
	counts["gc"]++
}

// recommit gives the repo a commit with an invalid rev, as an old version
// wrote, and then runs the offline migration that replaces it.
func (w *world) recommit(a *mAccount) {
	if a.broken {
		return
	}
	root, _ := repomodel.BuildTree(a.cids())
	w.plant(a, "legacy-"+a.rev, root, nil)
	res, err := RunRecommitMigration(context.Background(), w.mdb.gdb, RecommitOptions{Dids: []string{a.did}, Logger: discardLogger()})
	w.must(err, "recommit")
	w.must(res[0].Err, "recommit")
	a.leftovers, a.indexBehind = true, true
	w.syncHead(a)
	// The tool is another process.
	w.s.evtpersister.Lk.Lock()
	w.s.evtpersister.broadcastStored(context.Background())
	w.s.evtpersister.Lk.Unlock()
	if a.active() {
		a.silent = false
		evts := creationEvents(a.did)
		w.expectEvents([]mEvent{evts[2], evts[0], evts[1]})
	} else {
		w.expectEvents(nil)
	}
	w.restart() // an operator runs it with the server stopped
	for _, a := range w.accts {
		a.indexBehind = false
	}
}

func (w *world) storedSeq() int64 {
	_, newest, _, err := w.s.evtpersister.EventSeqRange(context.Background())
	w.must(err, "seq range")
	return newest
}

func (w *world) deleteAccount(a *mAccount, counts map[string]int) {
	if len(w.accts) == 1 {
		return
	}
	ctx := context.Background()
	w.must(w.s.db.Exec(ctx, "UPDATE repos SET account_delete_code = ?, account_delete_code_expires_at = ? WHERE did = ?", nil, "CODE", time.Now().UTC().Add(time.Hour), a.did).Error, "set code")
	body := map[string]any{"did": a.did, "password": a.password, "token": "CODE"}
	got := w.do(ctx, request{method: "POST", nsid: "com.atproto.server.deleteAccount", body: body})
	if a.takendown {
		if got.code != 401 {
			w.failf("delete of a taken-down account: %s", got)
		}
		w.expectEvents(nil)
		return
	}
	if got.code != 200 {
		w.failf("delete account: %s", got)
	}
	w.accts = slices.DeleteFunc(w.accts, func(b *mAccount) bool { return b == a })
	w.deleted[a.did] = true
	// Its events are gone, except the one saying so.
	w.forgetFrames(func(e *repomodel.Event) bool { return e.DID == a.did })
	w.expectEvents([]mEvent{{typ: "#account", did: a.did, status: "deleted"}})
	w.checkAll()
	counts["account-deleted"]++
	// They are only hidden until the clean-up comes round, which may be never.
	if len(w.deleted)%2 == 0 {
		w.must(w.s.removeDeletedEvents(ctx), "remove the events of deleted accounts")
		for _, query := range []string{"SELECT did FROM account_deletions", "SELECT did FROM event_records WHERE did NOT IN (SELECT did FROM repos) GROUP BY did HAVING COUNT(*) > 1"} {
			w.rows(query, nil, func(scan func(...any) error) error {
				var did string
				err := scan(&did)
				w.failf("the clean-up left something of the deleted %s: %s", did, query)
				return err
			})
		}
		w.checkAll()
	}
}

func (w *world) forgetFrames(drop func(*repomodel.Event) bool) {
	for seq, frame := range w.frames {
		e, err := repomodel.ParseFrame(frame)
		w.must(err, "parse frame")
		if drop(e) {
			delete(w.frames, seq)
		}
	}
}

// prune ages out every event but the newest. Consumers further behind have
// lost events.
func (w *world) prune() {
	w.must(w.s.evtpersister.pruneExpired(context.Background(), time.Now().Add(2*time.Hour)), "prune")
	newest := w.storedSeq()
	w.forgetFrames(func(e *repomodel.Event) bool { return e.Seq != newest })
	w.snapshots = slices.DeleteFunc(w.snapshots, func(c *repomodel.Consumer) bool { return c.Cursor < newest })
	w.checkStored(0)
}

// read compares one read endpoint with the model.
func (w *world) read(a *mAccount, op mOp) {
	kind := op.A % 9
	coll := modelColls[op.B%len(modelColls)]
	keys := modelKeys()[coll]
	rkey := keys[op.B/4%len(keys)]
	path := coll + "/" + rkey
	var got *reply
	switch kind {
	case 0:
		got = w.get("com.atproto.repo.getRecord", "repo", a.did, "collection", coll, "rkey", rkey)
	case 1:
		got = w.get("com.atproto.repo.listRecords", "repo", a.did, "collection", coll, "limit", fmt.Sprint(1+op.B%7), "reverse", fmt.Sprint(op.B%2 == 0))
	case 2:
		got = w.get("com.atproto.sync.getRecord", "did", a.did, "collection", coll, "rkey", rkey)
	case 3:
		got = w.get("com.atproto.sync.getRepo", "did", a.did)
	case 4:
		got = w.get("com.atproto.sync.getLatestCommit", "did", a.did)
	case 5:
		got = w.get("com.atproto.sync.listBlobs", "did", a.did)
	case 6:
		c := repomodel.SumRawCID(modelBlobs()[op.B%len(modelBlobs())])
		got = w.get("com.atproto.sync.getBlob", "did", a.did, "cid", c.String())
	case 7:
		q := url.Values{"did": {a.did}, "cids": {a.root.String()}}
		for _, r := range a.recs {
			q.Add("cids", r.cid.String())
		}
		got = w.do(context.Background(), request{method: "GET", nsid: "com.atproto.sync.getBlocks", query: q})
	case 8:
		w.accountStatus(a)
		return
	}
	if kind <= 1 && !a.active() {
		// As in the reference, the repo methods don't tell an inactive
		// account from an unknown one.
		if got.code != 400 || got.error() != "InvalidRequest" {
			w.failf("read %d of an inactive account: %s, want InvalidRequest", kind, got)
		}
		return
	}
	if !a.active() {
		want := "RepoDeactivated"
		if a.takendown {
			want = "RepoTakendown"
		}
		if kind == 0 {
			// The record of an account that isn't active is asked of an AppView.
			// There is none here, so it can't be found.
			want = "InvalidRequest"
		}
		if got.code != 400 || got.error() != want {
			w.failf("read %d of an inactive account: %s, want %s", kind, got, want)
		}
		return
	}
	if kind == 0 && a.recs[path] == nil {
		if got.code != 400 || got.error() != "RecordNotFound" {
			w.failf("getRecord of an absent record: %s", got)
		}
		return
	}
	if kind == 6 {
		c := repomodel.SumRawCID(modelBlobs()[op.B%len(modelBlobs())])
		if b := a.blobs[c]; b == nil || a.refCount(c) == 0 {
			if got.code != 400 || got.error() != "BlobNotFound" {
				w.failf("getBlob of an absent blob: %s", got)
			}
		} else if got.code != 200 || !bytes.Equal(got.body, b.data) {
			w.failf("getBlob: %s, want %d bytes", got, len(b.data))
		}
		return
	}
	if got.code != 200 {
		w.failf("read %d: %s", kind, got)
	}
	switch kind {
	case 0:
		w.sameRecord(a, path, got.json)
	case 1:
		w.listRecords(a, coll, 1+op.B%7, op.B%2 == 0, got)
	case 2:
		car, err := repomodel.ParseCAR(got.body)
		w.must(err, "record proof")
		if len(car.Roots) != 1 || car.Roots[0] != a.root {
			w.failf("the record proof is rooted at %v, the head is %s", car.Roots, a.root)
		}
		w.must(a.checkProof(car, path), "record proof")
	case 3:
		car, err := repomodel.ParseCAR(got.body)
		w.must(err, "getRepo")
		if len(car.Roots) != 1 || car.Roots[0] != a.root {
			w.failf("getRepo is rooted at %v, the head is %s", car.Roots, a.root)
		}
		if !maps.EqualFunc(car.Map(), w.storedBlocks(a.did), bytes.Equal) {
			w.failf("getRepo does not serve the stored blocks")
		}
	case 4:
		if got.json["cid"] != a.root.String() || got.json["rev"] != a.rev {
			w.failf("getLatestCommit: %s, want %s %s", got, a.root, a.rev)
		}
	case 5:
		want := map[string]bool{}
		for _, r := range a.recs {
			for _, c := range r.blobs {
				want[c.String()] = true
			}
		}
		cids := got.json["cids"].([]any)
		for _, c := range cids {
			if !want[c.(string)] {
				w.failf("listBlobs has %v", c)
			}
		}
		if len(cids) != len(want) {
			w.failf("listBlobs has %d blobs, want %d", len(cids), len(want))
		}
	case 7:
		car, err := repomodel.ParseCAR(got.body)
		w.must(err, "getBlocks")
		want := map[repomodel.CID]bool{a.root: true}
		for _, r := range a.recs {
			want[r.cid] = true
		}
		for _, b := range car.Blocks {
			if !want[b.CID] {
				w.failf("getBlocks sent %s unasked", b.CID)
			}
		}
		if len(car.Blocks) != len(want) {
			w.failf("getBlocks sent %d blocks, want %d", len(car.Blocks), len(want))
		}
	}
}

// checkProof checks that car alone proves a record present or absent under
// its root.
func (a *mAccount) checkProof(car *repomodel.CAR, path string) error {
	blocks := car.Map()
	commit, err := repomodel.ParseCommit(blocks[car.Roots[0]], a.key)
	if err != nil {
		return err
	}
	used := map[repomodel.CID]bool{car.Roots[0]: true}
	c, found, err := repomodel.Lookup(blocks, commit.Data, path, func(c repomodel.CID) { used[c] = true })
	if err != nil {
		return err
	}
	want := a.recs[path]
	if found != (want != nil) || found && c != want.cid {
		return fmt.Errorf("proves %s is %s, want %v", path, c, want)
	}
	if found {
		used[c] = true
		if _, ok := blocks[c]; !ok {
			return fmt.Errorf("lacks the record block")
		}
	}
	for c := range blocks {
		if !used[c] {
			return fmt.Errorf("has block %s, which the proof does not need", c)
		}
	}
	return nil
}

// sameRecord compares a served {uri, cid, value} with the model.
func (w *world) sameRecord(a *mAccount, path string, got map[string]any) {
	r := a.recs[path]
	if r == nil {
		w.failf("served %v, which is not in the model", got)
	}
	want, _ := json.Marshal(lexJSON(r.value))
	have, _ := json.Marshal(got["value"])
	var x, y any
	for _, p := range []struct {
		b  []byte
		to *any
	}{{want, &x}, {have, &y}} {
		d := json.NewDecoder(bytes.NewReader(p.b))
		d.UseNumber()
		w.must(d.Decode(p.to), "decode value")
	}
	if got["uri"] != "at://"+a.did+"/"+path || got["cid"] != r.cid.String() || !reflect.DeepEqual(x, y) {
		w.failf("served %v, want %s %s", got, r.cid, want)
	}
}

// listRecords pages through a collection, from its first page.
func (w *world) listRecords(a *mAccount, coll string, limit int, ascending bool, page *reply) {
	var want []string
	for _, p := range a.paths() {
		if strings.HasPrefix(p, coll+"/") {
			want = append(want, p)
		}
	}
	if !ascending {
		slices.Reverse(want)
	}
	for {
		items := page.json["records"].([]any)
		if len(items) > limit || len(items) > len(want) || len(items) < min(limit, len(want)) {
			w.failf("listRecords page has %d records, want %d", len(items), min(limit, len(want)))
		}
		for i, v := range items {
			w.sameRecord(a, want[i], v.(map[string]any))
		}
		want = want[len(items):]
		cursor, _ := page.json["cursor"].(string)
		if cursor == "" {
			if len(want) > 0 {
				w.failf("listRecords ended %d records early", len(want))
			}
			return
		}
		page = w.get("com.atproto.repo.listRecords", "repo", a.did, "collection", coll, "limit", fmt.Sprint(limit), "reverse", fmt.Sprint(ascending), "cursor", cursor)
		if page.code != 200 {
			w.failf("listRecords: %s", page)
		}
	}
}

func (w *world) accountStatus(a *mAccount) {
	if a.takendown {
		return
	}
	got := w.session(context.Background(), a, request{method: "GET", nsid: "com.atproto.server.checkAccountStatus"})
	if got.code != 200 {
		w.failf("checkAccountStatus: %s", got)
	}
	blocks, refs := w.storedBlocks(a.did), 0
	for c := range a.blobs {
		if a.refCount(c) > 0 {
			refs++
		}
	}
	// References to blobs never uploaded count as expected too.
	expected := map[repomodel.CID]bool{}
	for _, r := range a.recs {
		for _, c := range r.blobs {
			expected[c] = true
		}
	}
	want := map[string]any{
		"activated": !a.deactivated, "validDid": true, "repoCommit": a.root.String(), "repoRev": a.rev,
		"repoBlocks": num(len(blocks)), "indexedRecords": num(len(a.recs)), "privateStateValues": num(0),
		"expectedBlobs": num(len(expected)), "importedBlobs": num(len(a.blobs)),
	}
	if !reflect.DeepEqual(got.json, want) {
		w.failf("checkAccountStatus: %s, want %v", got, want)
	}
}

func num(n int) json.Number { return json.Number(fmt.Sprint(n)) }
