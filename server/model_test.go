package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"gitlab.com/yawning/secp256k1-voi/secec"

	"github.com/haileyok/cocoon/internal/repomodel"
)

// Model tests
//
// These drive the whole server (real routes, real database, real firehose)
// with random operation sequences and compare it, after every operation,
// with a plain model: for each account a map of path to record and a map of
// blobs. Everything derived from that (the MST, the stored blocks, the blob
// index, the events and what a firehose consumer makes of them) is recomputed
// by internal/repomodel, which shares no code with the server.
//
//	model_test.go          the model and the operations
//	model_world_test.go    one server under test: requests, checks, events
//	model_db_test.go       databases with fault injection
//	model_seq_test.go      random sequences, with shrinking
//	model_fault_test.go    a failure at every statement, and at COMMIT
//	model_race_test.go     concurrent writers, readers and reconnecting
//	                       subscribeRepos consumers, linearizability
//	model_crash_test.go    SIGKILL and restart
//
// Every failure prints a seed. COCOON_MODEL_SEED=<n> runs that seed alone.
// COCOON_MODEL_SOAK=<n> multiplies the number of seeds, for a long run.
// COCOON_TEST_POSTGRES_URL adds Postgres.

// soaking reports whether this is a long run.
func soaking() bool { return os.Getenv("COCOON_MODEL_SOAK") != "" }

// modelSeeds returns the seeds to run: def of them, from a fixed start so CI
// is reproducible, or what the environment asks for.
func modelSeeds(t testing.TB, def int) []uint64 {
	t.Helper()
	if s := os.Getenv("COCOON_MODEL_SEED"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return []uint64{n}
	}
	n, start := def*soakFactor(), uint64(1)
	if soakFactor() > 1 {
		start = mrand.Uint64() >> 20 // fresh seeds on every soak
		t.Logf("soak: seeds %d to %d", start, start+uint64(n)-1)
	}
	seeds := make([]uint64, n)
	for i := range seeds {
		seeds[i] = start + uint64(i)
	}
	return seeds
}

func soakFactor() int {
	n, err := strconv.Atoi(os.Getenv("COCOON_MODEL_SOAK"))
	if err != nil || n < 1 {
		return 1
	}
	return n
}

func modelRand(seed uint64) *mrand.Rand { return mrand.New(mrand.NewPCG(seed, 0x636f636f6f6e)) }

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// mRecord is one record of the model.
type mRecord struct {
	value map[string]any // in repomodel's CBOR value types
	cbor  []byte
	cid   repomodel.CID
	blobs []repomodel.CID // distinct, in order
}

type mBlob struct {
	data       []byte
	mime       string
	untethered bool
}

// mAccount is the model of one account.
type mAccount struct {
	did, handle, password string
	priv                  *secec.PrivateKey
	key                   *secec.PublicKey
	token                 string // a session, or "" after a takedown ended it

	deactivated, takendown bool

	recs  map[string]*mRecord
	blobs map[repomodel.CID]*mBlob
	root  repomodel.CID // head commit, as the server last reported it
	rev   string

	// broken: the stored tree is one an older cocoon could write and atmos
	// refuses to load. The next commit repairs it.
	broken bool
	// leftovers: blocks the head does not reach may remain. Repairs and the
	// recommit migration leave them to the repo GC, by design.
	leftovers bool
	// silent: the repo changed without an event, as it does while the
	// account is inactive. A #sync must announce the head before the next
	// #commit.
	silent bool
	// indexBehind: an offline tool changed the head without the blob index.
	// The next start rebuilds the index.
	indexBehind bool
	// copied is what a client got from getRepo at an earlier rev.
	copied struct {
		rev, checkedAt string
		blocks         repomodel.Blocks
	}
}

func (a *mAccount) active() bool { return !a.deactivated && !a.takendown }

func (a *mAccount) status() string {
	switch {
	case a.takendown:
		return "takendown"
	case a.deactivated:
		return "deactivated"
	}
	return ""
}

func (a *mAccount) cids() map[string]repomodel.CID {
	out := make(map[string]repomodel.CID, len(a.recs))
	for p, r := range a.recs {
		out[p] = r.cid
	}
	return out
}

func (a *mAccount) paths() []string { return slices.Sorted(maps.Keys(a.recs)) }

func (a *mAccount) refCount(c repomodel.CID) int {
	n := 0
	for _, r := range a.recs {
		if slices.Contains(r.blobs, c) {
			n++
		}
	}
	return n
}

// The pools operands come from. They are small, so sequences overwrite,
// delete and re-create the same keys and share record and blob contents.
var modelColls = []string{"app.bsky.feed.post", likeColl, "com.example.thing"}

const likeColl = "app.bsky.feed.like"

// modelKeys are record keys chosen so their paths cover MST layers 0 to 5:
// random short keys would nearly always build a tree two layers high.
var modelKeys = sync.OnceValue(func() map[string][]string {
	out := map[string][]string{}
	for _, coll := range modelColls {
		want := map[int]int{0: 8, 1: 5, 2: 3, 3: 2, 4: 1, 5: 1}
		for i := 0; len(want) > 0; i++ {
			key := "k" + strconv.FormatInt(int64(i), 36)
			if coll == likeColl { // its lexicon wants a TID
				key = repomodel.TID(1_700_000_000_000_000+uint64(i)*1_000_003, uint64(i))
			}
			layer := repomodel.KeyHeight(coll + "/" + key)
			if want[layer] == 0 {
				continue
			}
			out[coll] = append(out[coll], key)
			if want[layer]--; want[layer] == 0 {
				delete(want, layer)
			}
		}
		if coll == likeColl {
			continue
		}
		// Keys whose order depends on the collation in use.
		out[coll] = append(out[coll], "self", "Self", "a-b", "a_b", "a.b", "aB", "~x")
	}
	return out
})

var badKeys = []string{"has space", "a/b", "..", "", "é", strings.Repeat("x", 513)}

// modelBlobs are the uploads: empty, small, exactly one stored part and more.
var modelBlobs = sync.OnceValue(func() [][]byte {
	return [][]byte{
		[]byte("blob one"), []byte("blob two"), []byte("blob three"), {},
		[]byte(strings.Repeat("p", blockSize)), []byte(strings.Repeat("q", blockSize+17)),
	}
})

var modelMimes = []string{"text/plain", "application/x-model", "application/octet-stream"}

// mWrite is one write of a batch. Its operands are indexes into pools or the
// account's present keys, so an op still means something when the shrinker
// removes the ones before it.
type mWrite struct {
	Action string // create, update, delete, put
	Coll   int
	Key    int // negative: one of the account's present records
	Auto   bool
	BadKey int // from 1: an invalid key
	Val    int
	Blobs  []int
	BadRef int // 1: wrong mime type, 2: wrong size
	Swap   int // swapRecord: 0 none, 1 right, 2 wrong, 3 null
}

// mOp is one operation.
type mOp struct {
	Kind   string
	Acct   int
	Writes []mWrite `json:",omitempty"`
	Swap   int      `json:",omitempty"` // swapCommit: 0 none, 1 right, 2 stale
	A, B   int      `json:",omitempty"`
	Seed   uint64   `json:",omitempty"`
}

func (op mOp) String() string {
	b, _ := json.Marshal(op)
	return string(b)
}

// opWeights are the operation kinds and how often each comes up in a broad
// run. Every sequence rescales them at random (swarm testing), so some are
// dominated by a few kinds.
var opWeights = map[string]int{
	"create": 18, "put": 22, "delete": 12, "batch": 18, "upload": 8,
	"older-write": 5, "read": 10, "restart": 2, "deactivate": 2, "activate": 4,
	"takedown": 1, "untakedown": 2, "admin-deactivate": 1, "admin-activate": 1,
	"import": 3, "bad-import": 1, "break-tree": 2, "gc": 2, "recommit": 1,
	"pack": 25, "unpack": 1,
	"new-account": 1, "delete-account": 1, "prune": 1, "check-repos": 3,
}

// genOps makes a sequence of n operations.
func genOps(r *mrand.Rand, n int) []mOp {
	kinds := slices.Sorted(maps.Keys(opWeights))
	weights := make([]float64, len(kinds))
	total := 0.0
	for i, k := range kinds {
		f := []float64{0, 0.3, 1, 1, 1, 3}[r.IntN(6)]
		switch k {
		case "create", "put", "batch":
			f = max(f, 0.3) // something must write
		case "activate", "untakedown":
			f = max(f, 1) // or a sequence spends its time refused
		}
		weights[i] = f * float64(opWeights[k])
		total += weights[i]
	}
	ops := make([]mOp, n)
	for i := range ops {
		x := r.Float64() * total
		k := 0
		for k < len(kinds)-1 && x >= weights[k] {
			x -= weights[k]
			k++
		}
		ops[i] = genOp(r, kinds[k])
	}
	return ops
}

func genOp(r *mrand.Rand, kind string) mOp {
	op := mOp{Kind: kind, Acct: r.IntN(8), A: r.IntN(1 << 16), B: r.IntN(1 << 16), Seed: r.Uint64()}
	switch kind {
	case "create", "put", "delete":
		op.Writes = []mWrite{genWrite(r, kind)}
	case "batch":
		for range 1 + r.IntN(1+r.IntN(12)) {
			op.Writes = append(op.Writes, genWrite(r, []string{"create", "create", "update", "delete"}[r.IntN(4)]))
		}
		if len(op.Writes) > 1 && r.IntN(3) == 0 {
			// The same path again, later in the batch.
			op.Writes[0].Auto = false
			w := op.Writes[0]
			w.Action = []string{"update", "delete", "create"}[r.IntN(3)]
			w.Val = r.IntN(6)
			op.Writes = append(op.Writes, w)
		}
	}
	if kind == "older-write" {
		kind = op.olderKind()
		op.Writes = genOp(r, kind).Writes
	}
	if kind == "batch" {
		for i := range op.Writes {
			op.Writes[i].Swap = 0 // applyWrites has no swapRecord
		}
	}
	if op.Writes != nil && r.IntN(5) == 0 {
		op.Swap = 1 + r.IntN(2)
	}
	return op
}

func genWrite(r *mrand.Rand, action string) mWrite {
	w := mWrite{Action: action, Coll: r.IntN(len(modelColls)), Key: r.IntN(64), Val: r.IntN(6)}
	if action != "create" && r.IntN(4) > 0 {
		w.Key = -1 - r.IntN(64)
	}
	if action == "create" && r.IntN(3) == 0 {
		w.Auto = true
	}
	if !w.Auto && r.IntN(40) == 0 {
		w.BadKey = 1 + r.IntN(len(badKeys))
	}
	if action != "delete" && r.IntN(3) == 0 {
		for range 1 + r.IntN(3) {
			w.Blobs = append(w.Blobs, r.IntN(14))
		}
		if r.IntN(12) == 0 {
			w.BadRef = 1 + r.IntN(2)
		}
	}
	if (action == "put" || action == "delete") && r.IntN(5) == 0 {
		w.Swap = 1 + r.IntN(3)
	}
	return w
}

// modelValue is record contents number n for coll, naming blobs. Likes are
// valid, the others need not be. Likes n and n+3 have the same subject.
func modelValue(coll string, n int, blobs []any) map[string]any {
	v := map[string]any{"$type": coll, "text": fmt.Sprintf("value %d é🥥", n)}
	if coll == likeColl {
		v["subject"] = map[string]any{
			"uri": fmt.Sprintf("at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3jzfcijpj2z2%c", 'a'+n%3),
			"cid": repomodel.SumCID([]byte("a post")).String(),
		}
		v["createdAt"] = fmt.Sprintf("2026-01-%02dT00:00:00.000Z", n+1)
	}
	switch n {
	case 1:
		v["n"] = int64(-9007199254740991)
		v["big"] = int64(9007199254740991)
	case 2:
		v["list"] = []any{int64(0), int64(23), int64(24), int64(255), int64(256), int64(65536), true, nil, map[string]any{}}
	case 3:
		v["link"] = repomodel.SumCID([]byte("somewhere else"))
		v["bytes"] = []byte{0, 1, 2, 255}
	case 4:
		v["nested"] = map[string]any{"b": map[string]any{"a": []any{}}, "aa": "", "c": false}
	}
	if len(blobs) > 0 {
		v["embed"] = map[string]any{"images": blobs}
	}
	return v
}

// subject is what a like points at, "" for any other record.
func (r *mRecord) subject() string {
	if s, ok := r.value["subject"].(map[string]any); ok && r.value["$type"] == likeColl {
		return s["uri"].(string)
	}
	return ""
}

// backlink is the records.backlink column of r in account did: 32 bits of the
// account's hash, then 32 of the link's.
func (r *mRecord) backlink(did string) sql.NullInt64 {
	out := sql.NullInt64{Valid: r.value["$type"] == likeColl}
	if s := r.subject(); s != "" {
		account, link := sha256.Sum256([]byte(did)), sha256.Sum256([]byte(did+"\x00"+likeColl+"\x00"+s))
		out.Int64 = int64(binary.BigEndian.Uint64(append(account[:4:4], link[:4]...)))
	}
	return out
}

func newMRecord(value map[string]any) *mRecord {
	r := &mRecord{value: value, cbor: repomodel.EncodeCBOR(value)}
	r.cid = repomodel.SumCID(r.cbor)
	if embed, ok := value["embed"].(map[string]any); ok {
		for _, b := range embed["images"].([]any) {
			c := b.(map[string]any)["ref"].(repomodel.CID)
			if !slices.Contains(r.blobs, c) {
				r.blobs = append(r.blobs, c)
			}
		}
	}
	return r
}

// lexJSON is a value's JSON form, with $link and $bytes.
func lexJSON(v any) any {
	switch v := v.(type) {
	case repomodel.CID:
		return map[string]any{"$link": v.String()}
	case []byte:
		return map[string]any{"$bytes": base64.RawStdEncoding.EncodeToString(v)}
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = lexJSON(v[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k := range v {
			out[k] = lexJSON(v[k])
		}
		return out
	}
	return v
}

// mEvent is an event the model expects.
type mEvent struct {
	typ    string // "#commit", ...
	did    string
	ops    []repomodel.RepoOp // of a #commit, by path
	status string             // of an #account, "" when active
}

func (e mEvent) String() string {
	s := e.typ + " " + e.did + " " + e.status
	for _, op := range e.ops {
		s += fmt.Sprintf("\n    %s %s %s <- %s", op.Action, op.Path, op.CID, op.Prev)
	}
	return s
}

// observed reduces a received event to the same form.
func observed(e *repomodel.Event) mEvent {
	out := mEvent{typ: e.Type, did: e.DID}
	if e.Type == "#account" {
		out.status, _ = e.Body["status"].(string)
	}
	if e.Type == "#commit" {
		for _, v := range e.Body["ops"].([]any) {
			m := v.(map[string]any)
			op := repomodel.RepoOp{Action: m["action"].(string), Path: m["path"].(string)}
			op.CID, _ = m["cid"].(repomodel.CID)
			op.Prev, _ = m["prev"].(repomodel.CID)
			out.ops = append(out.ops, op)
		}
		sortOps(out.ops)
	}
	return out
}

func sortOps(ops []repomodel.RepoOp) {
	sort.Slice(ops, func(i, j int) bool { return ops[i].Path < ops[j].Path })
}

// netOps are the ops turning before into after.
func netOps(before, after map[string]repomodel.CID) []repomodel.RepoOp {
	var ops []repomodel.RepoOp
	for p, c := range after {
		switch prev := before[p]; prev {
		case c:
		case "":
			ops = append(ops, repomodel.RepoOp{Action: "create", Path: p, CID: c})
		default:
			ops = append(ops, repomodel.RepoOp{Action: "update", Path: p, CID: c, Prev: prev})
		}
	}
	for p, c := range before {
		if _, ok := after[p]; !ok {
			ops = append(ops, repomodel.RepoOp{Action: "delete", Path: p, Prev: c})
		}
	}
	sortOps(ops)
	return ops
}

// resolvedWrite is an mWrite with its operands looked up in the model.
type resolvedWrite struct {
	mWrite
	coll, rkey string
	rec        *mRecord
	swap       any // swapRecord's JSON value; absent if swapSet is false
	swapSet    bool
}

func (w *resolvedWrite) path() string { return w.coll + "/" + w.rkey }

// resolve looks w's operands up for account a.
func (a *mAccount) resolve(w mWrite) resolvedWrite {
	out := resolvedWrite{mWrite: w, coll: modelColls[w.Coll%len(modelColls)]}
	present := a.paths()
	switch {
	case w.BadKey > 0:
		out.rkey = badKeys[(w.BadKey-1)%len(badKeys)]
	case w.Key < 0 && len(present) > 0:
		out.coll, out.rkey, _ = strings.Cut(present[-w.Key%len(present)], "/")
	case w.Auto:
	default:
		keys := modelKeys()[out.coll]
		k := max(w.Key, -w.Key)
		out.rkey = keys[k%len(keys)]
		// Mostly create what is absent: a refused write tests little.
		for i := 1; w.Action == "create" && k%5 > 0 && i < len(keys) && a.recs[out.path()] != nil; i++ {
			out.rkey = keys[(k+i)%len(keys)]
		}
	}
	if w.Action != "delete" {
		var refs []any
		for i, b := range w.Blobs {
			data := modelBlobs()[b%len(modelBlobs())]
			// Mostly name what is uploaded, likewise.
			for j := 1; b < 12 && j < len(modelBlobs()) && a.blobs[repomodel.SumRawCID(data)] == nil; j++ {
				data = modelBlobs()[(b+j)%len(modelBlobs())]
			}
			c := repomodel.SumRawCID(data)
			mime, size := modelMimes[0], len(data)
			if stored := a.blobs[c]; stored != nil {
				mime = stored.mime
			}
			if i == 0 && w.BadRef == 1 {
				mime = "image/wrong"
			}
			if i == 0 && w.BadRef == 2 {
				size++
			}
			refs = append(refs, map[string]any{"$type": "blob", "ref": c, "mimeType": mime, "size": int64(size)})
		}
		out.rec = newMRecord(modelValue(out.coll, w.Val, refs))
	}
	cur := a.recs[out.path()]
	switch w.Swap {
	case 1:
		if cur != nil {
			out.swap, out.swapSet = cur.cid.String(), true
		}
	case 2:
		out.swap, out.swapSet = repomodel.SumCID([]byte("no such record")).String(), true
	case 3:
		if w.Action == "put" {
			out.swap, out.swapSet = nil, true
		}
	}
	return out
}

// writeOutcome is what the model says a write request does.
type writeOutcome struct {
	errs   []string // the acceptable errors; empty for success
	noop   bool     // nothing changes: no commit, no event
	after  map[string]*mRecord
	blobs  map[repomodel.CID]*mBlob
	events []mEvent
}

// validates reports whether op asks the server to check its records against
// their lexicons. Posts here would not pass.
func (op mOp) validates(ws []resolvedWrite) bool {
	return op.A%4 > 0 && !slices.ContainsFunc(ws, func(w resolvedWrite) bool { return w.coll == modelColls[0] })
}

// dedupes reports whether op is a create that deletes the older likes of the
// same subject: only createRecord does that, and only if it validates.
func (op mOp) dedupes(ws []resolvedWrite) bool {
	return op.Kind == "create" && op.validates(ws) && ws[0].coll == likeColl
}

// evalWrites applies op's writes ws to a's model, sequentially and all or
// nothing.
func (a *mAccount) evalWrites(op mOp, ws []resolvedWrite) writeOutcome {
	var out writeOutcome
	// putRecord and deleteRecord do nothing if nothing changes, whatever the
	// request says to swap.
	single := op.Kind == "put" || op.Kind == "delete"
	if single && ws[0].BadKey == 0 {
		cur := a.recs[ws[0].path()]
		if rec := ws[0].rec; rec == nil && cur == nil || rec != nil && cur != nil && cur.cid == rec.cid {
			out.noop = true
			return out
		}
	}
	fail := func(name string) {
		if !slices.Contains(out.errs, name) {
			out.errs = append(out.errs, name)
		}
	}
	if op.Swap == 2 {
		fail("InvalidSwap")
	}
	after := maps.Clone(a.recs)
	keep := map[repomodel.CID]bool{}
	touched := map[repomodel.CID]bool{}
	for _, w := range ws {
		path := w.path()
		if w.BadKey > 0 {
			fail("InvalidRequest")
			continue
		}
		if op.dedupes(ws) {
			for p, r := range a.recs {
				if r.subject() == w.rec.subject() {
					for _, c := range r.blobs {
						touched[c] = true
					}
					delete(after, p)
				}
			}
		}
		cur := after[path]
		if w.swapSet {
			want := ""
			if cur != nil {
				want = cur.cid.String()
			}
			got, _ := w.swap.(string)
			if got != want {
				fail("InvalidSwap")
			}
		}
		switch w.Action {
		case "create":
			if cur != nil {
				fail("InvalidRequest")
			}
		case "update":
			if cur == nil {
				fail("InvalidRequest")
			}
		}
		if cur != nil {
			for _, c := range cur.blobs {
				touched[c] = true
			}
		}
		if w.Action == "delete" {
			delete(after, path)
			continue
		}
		committed := a.recs[path]
		for _, ref := range blobRefsOf(w.rec) {
			c := ref["ref"].(repomodel.CID)
			if committed != nil && slices.Contains(committed.blobs, c) {
				continue // carried over, never checked
			}
			b := a.blobs[c]
			switch {
			case b == nil:
				fail("BlobNotFound")
			case b.untethered && ref["mimeType"] != b.mime:
				fail("InvalidMimeType")
			case b.untethered && ref["size"] != int64(len(b.data)):
				fail("InvalidSize")
			}
		}
		for _, c := range w.rec.blobs {
			keep[c], touched[c] = true, true
		}
		after[path] = w.rec
	}
	if len(out.errs) > 0 {
		return out
	}
	out.after = after
	next := mAccount{recs: after}
	out.blobs = map[repomodel.CID]*mBlob{}
	for c, b := range a.blobs {
		if touched[c] && !keep[c] && next.refCount(c) == 0 {
			continue // freed with its last reference
		}
		n := *b
		if keep[c] {
			n.untethered = false
		}
		out.blobs[c] = &n
	}
	if a.active() {
		if a.broken {
			out.events = append(out.events, mEvent{typ: "#sync", did: a.did})
		}
		out.events = append(out.events, mEvent{typ: "#commit", did: a.did, ops: netOps(a.cids(), next.cids())})
	}
	return out
}

func blobRefsOf(r *mRecord) []map[string]any {
	embed, ok := r.value["embed"].(map[string]any)
	if !ok {
		return nil
	}
	var out []map[string]any
	for _, b := range embed["images"].([]any) {
		out = append(out, b.(map[string]any))
	}
	return out
}

// modelServerKey signs every model server's sessions.
var modelServerKey = sync.OnceValue(func() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
})

// fakePLC answers as a PLC directory that knows every genesis op it is sent.
// It replaces the network.
type fakePLC struct {
	mu  sync.Mutex
	ops map[string]map[string]any
}

func (p *fakePLC) RoundTrip(r *http.Request) (*http.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	respond := func(code int, body any) (*http.Response, error) {
		b, _ := json.Marshal(body)
		return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Request: r,
			Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	}
	did, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if r.Method == http.MethodPost {
		var op map[string]any
		if err := json.NewDecoder(r.Body).Decode(&op); err != nil {
			return nil, err
		}
		p.ops[did] = op
		return respond(200, nil)
	}
	op, ok := p.ops[did]
	if !ok || rest != "data" {
		return respond(404, map[string]string{"message": "not found"})
	}
	return respond(200, map[string]any{"did": did, "verificationMethods": op["verificationMethods"],
		"rotationKeys": op["rotationKeys"], "alsoKnownAs": op["alsoKnownAs"], "services": op["services"]})
}
