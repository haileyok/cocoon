package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/repomodel"
)

// faultCase is one operation to interrupt. prep brings the account to a
// state in which the operation has an effect.
type faultCase struct {
	name string
	prep func(w *world, a *mAccount)
	op   mOp
}

func single(action string, key, val int, blobs ...int) []mWrite {
	return []mWrite{{Action: action, Key: key, Val: val, Blobs: blobs}}
}

// quiet runs an operation that is not under test.
func (w *world) quiet(kind string, writes ...mWrite) {
	w.apply(mOp{Kind: kind, Writes: writes}, map[string]int{})
}

func faultCases() []faultCase {
	absent := func(w *world, a *mAccount) { w.quiet("delete", single("delete", 1, 0)...) }
	present := func(w *world, a *mAccount) { w.quiet("put", single("put", 1, 0, 0)...) }
	uploaded := func(w *world, a *mAccount) {
		for i := range 2 {
			w.apply(mOp{Kind: "upload", A: i}, map[string]int{})
		}
	}
	active := func(w *world, a *mAccount) {
		if !a.active() {
			w.quiet("activate")
		}
	}
	inactive := func(w *world, a *mAccount) {
		if a.active() {
			w.quiet("deactivate")
		}
		w.quiet("put", mWrite{Action: "put", Key: 2, Val: len(a.recs) % 5})
	}
	return []faultCase{
		{name: "create", prep: func(w *world, a *mAccount) { active(w, a); absent(w, a); uploaded(w, a) }, op: mOp{Kind: "create", Writes: single("create", 1, 1, 0)}},
		{name: "update", prep: func(w *world, a *mAccount) { uploaded(w, a); present(w, a) }, op: mOp{Kind: "put", Writes: single("put", 1, 2, 1)}},
		{name: "delete", prep: func(w *world, a *mAccount) { uploaded(w, a); present(w, a) }, op: mOp{Kind: "delete", Writes: single("delete", 1, 0)}},
		{name: "batch", prep: func(w *world, a *mAccount) {
			uploaded(w, a)
			present(w, a)
			w.quiet("delete", single("delete", 3, 0)...)
		}, op: mOp{Kind: "batch", Writes: []mWrite{
			{Action: "update", Key: 1, Val: 3}, {Action: "create", Key: 3, Val: 1, Blobs: []int{1}}, {Action: "delete", Key: 3},
			{Action: "create", Coll: 1, Key: 3, Val: 2, Blobs: []int{0}}, {Action: "delete", Coll: 1, Key: 3},
		}}},
		{name: "first write", prep: func(w *world, a *mAccount) { active(w, a); uploaded(w, a); present(w, a); w.uncheck(a) }, op: mOp{Kind: "put", Writes: single("put", 1, 2)}},
		{name: "write of an equal record", prep: func(w *world, a *mAccount) {
			active(w, a)
			absent(w, a)
			w.quiet("put", single("put", 4, 1)...)
		}, op: mOp{Kind: "create", Writes: single("create", 1, 1)}},
		{name: "delete of an equal record", prep: func(w *world, a *mAccount) {
			active(w, a)
			w.quiet("put", single("put", 4, 1)...)
			w.quiet("put", single("put", 1, 1)...)
		}, op: mOp{Kind: "delete", Writes: single("delete", 1, 0)}},
		{name: "write while deactivated", prep: func(w *world, a *mAccount) { uploaded(w, a); present(w, a); inactive(w, a) }, op: mOp{Kind: "put", Writes: single("put", 1, 2, 1)}},
		{name: "repair", prep: func(w *world, a *mAccount) { active(w, a); uploaded(w, a); present(w, a); w.quiet("break-tree") }, op: mOp{Kind: "put", Writes: single("put", 1, 2, 1)}},
		{name: "upload", prep: func(w *world, a *mAccount) {
			// Freed by the delete, so each upload is a new one.
			w.apply(mOp{Kind: "upload", A: 5}, map[string]int{})
			w.quiet("put", single("put", 5, 1, 5)...)
			w.quiet("delete", single("delete", 5, 0)...)
		}, op: mOp{Kind: "upload", A: 5}},
		{name: "import", prep: func(w *world, a *mAccount) { uploaded(w, a); inactive(w, a) }, op: mOp{Kind: "import", A: 1, Seed: 7}},
		{name: "activate", prep: inactive, op: mOp{Kind: "activate"}},
		{name: "deactivate", prep: active, op: mOp{Kind: "deactivate"}},
		{name: "admin activate", prep: inactive, op: mOp{Kind: "admin-activate"}},
		{name: "admin deactivate", prep: active, op: mOp{Kind: "admin-deactivate"}},
		{name: "takedown", prep: func(w *world, a *mAccount) {
			if a.takendown {
				w.quiet("untakedown")
			}
			active(w, a)
		}, op: mOp{Kind: "takedown"}},
		{name: "lift takedown", prep: func(w *world, a *mAccount) {
			if !a.takendown {
				w.quiet("takedown")
			}
		}, op: mOp{Kind: "untakedown"}},
		{name: "delete account", prep: func(w *world, a *mAccount) {
			w.quiet("untakedown")
			active(w, a)
			present(w, a)
			for len(w.accts) < 2 {
				w.addAccount("")
			}
		}, op: mOp{Kind: "delete-account"}},
	}
}

// requestDone stops an operation once its request has been answered.
type requestDone struct{}

// TestModelFaults interrupts every operation at every database statement,
// COMMIT included: the statement fails, or the client goes away just before
// or just after it. Whatever is answered, the operation has then happened in
// full (rows, blocks, blob counts, events, cached state) or not at all.
func TestModelFaults(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		for _, fc := range faultCases() {
			t.Run(strings.ReplaceAll(fc.name, " ", "-"), func(t *testing.T) {
				t.Parallel()
				runner := newSeqRunner(t, backend)
				modes := []faultMode{faultError, faultCancel, faultCancelAfter}
				if backend == "postgres" {
					modes = append(modes, faultLostAck)
				}
				if fc.op.Kind == "import" {
					modes = append(modes, faultStop)
				}
				fired := 0
				for _, mode := range modes {
					fired += runner.faults(t, fc, mode)
				}
				if fired == 0 {
					t.Fatal("no fault was ever injected")
				}
			})
		}
	})
}

// faults runs fc once for each statement it executes, with mode at that
// statement, and returns how many faults it injected.
func (r *seqRunner) faults(t *testing.T, fc faultCase, mode faultMode) (fired int) {
	defer fatalFailure(t)
	mdb, done := r.open()
	defer func() { done() }()
	w := newWorld(t, mdb, 1)
	defer func() { w.stopEvts() }()
	for i := range 6 {
		w.quiet("put", mWrite{Action: "put", Coll: i % 3, Key: i + 6, Val: i % 4})
	}
	// Without a fault it all happens. This also lists the statements.
	if msg := w.try(func() { fc.prep(w, w.accts[0]) }); msg != "" {
		t.Fatalf("preparing: %s", msg)
	}
	if _, _, msg := w.interrupted(fc.op, 1<<30, mode); msg != "" {
		t.Fatalf("with no fault: %s", msg)
	}
	whole := w.stmts
	for len(w.accts) == 0 {
		w.addAccount("")
	}
	for at := 0; ; at++ {
		if at > 500 {
			t.Fatal("the operation never ends")
		}
		if msg := w.try(func() {
			fc.prep(w, w.accts[0])
			w.checkAll()
			// The last fault may have hit the reading back of an event whose
			// COMMIT only looked failed. Send it, or it comes with the next.
			w.s.evtpersister.Lk.Lock()
			w.s.evtpersister.broadcastStored(context.Background())
			w.s.evtpersister.Lk.Unlock()
		}); msg != "" {
			t.Fatalf("%s at statement %d, preparing: %s", mode, at, msg)
		}
		if r.backend == "postgres" && !soaking() && at%5 != int(mode)%5 && (at >= len(whole) || whole[at] != "COMMIT") {
			continue // sampled: each statement is a round trip
		}
		hit, how, msg := w.interrupted(fc.op, at, mode)
		where := fmt.Sprintf("%s at statement %d (%.90s)", mode, at, hit)
		if msg != "" {
			t.Errorf("%s: %s", where, msg)
			return fired
		}
		if hit == "" {
			return fired
		}
		fired++
		if testing.Verbose() && strings.HasPrefix(how, "error, done") {
			t.Logf("%s: %s", where, how)
		}
		// The next operations must find the account as it was left.
		if msg := w.try(func() {
			w.quiet("put", mWrite{Action: "put", Key: 9, Val: at % 5})
			w.checkAll()
			w.checkReplays()
		}); msg != "" {
			t.Errorf("%s, then a write: %s", where, msg)
			return fired
		}
	}
}

// interrupted runs op with a fault at its at-th statement and decides
// whether it happened. hit is the statement, "" if op has fewer.
func (w *world) interrupted(op mOp, at int, mode faultMode) (hit, how, violation string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var got *reply
	// Deleting an account takes more statements, and so tries, than one
	// client may make in five minutes.
	w.s.deleteAccountLimits = limitPool{}
	w.intercept = func(r request) *reply {
		if mode == faultStop {
			cancel = w.s.imports.stop // which an import follows, and not its client's leaving
		}
		w.mdb.faults.arm(at, mode, cancel)
		got = w.send(ctx, r)
		w.stmts, hit = w.mdb.faults.disarm()
		panic(requestDone{})
	}
	func() {
		defer func() {
			w.intercept = nil
			if p := recover(); p != nil && p != any(requestDone{}) {
				panic(p)
			}
		}()
		w.apply(op, map[string]int{})
	}()
	w.collect()
	if mode == faultStop && hit != "" {
		w.restart()
	}
	for _, a := range w.accts {
		if w.s.repoGates.isShut(a.did) {
			return hit, "", "the repo was left closed"
		}
	}
	// An import may have left blocks that nothing reaches, for
	// accountCleanupRoutine to remove.
	w.must(w.s.settleImports(context.Background()), "settle imports")
	before := w.save()
	// A deletion may have left rows that nothing reads, for
	// accountDeletionRoutine to remove.
	w.must(w.s.finishAccountDeletions(context.Background()), "finish deletions")
	w.must(w.s.removeDeletedEvents(context.Background()), "remove the events of deleted accounts")

	nothing := w.try(func() { w.expectEvents(nil); w.checkAll() })
	if nothing == "" && got.code != 200 {
		return hit, "error, nothing done", ""
	}
	w.restore(before)
	everything := w.try(func() {
		w.intercept = func(request) *reply { return w.successReply(op) }
		defer func() { w.intercept = nil }()
		w.apply(op, map[string]int{})
		w.intercept = nil
		w.checkAll()
	})
	switch {
	case everything == "" && got.code == 200:
		return hit, "success", ""
	case everything == "":
		return hit, fmt.Sprintf("error, done (answered %d)", got.code), ""
	case nothing == "":
		return hit, "", fmt.Sprintf("answered %s, but nothing happened", got)
	}
	return hit, "", fmt.Sprintf("answered %s, and the operation half happened\n  as if it had not: %s\n  as if it had: %s", got, nothing, everything)
}

// successReply is what op would have answered, from what is stored.
func (w *world) successReply(op mOp) *reply {
	a := w.accts[op.Acct%len(w.accts)]
	out := map[string]any{}
	if op.Kind == "upload" {
		data := modelBlobs()[op.A%len(modelBlobs())]
		out["blob"] = map[string]any{
			"$type": "blob", "ref": map[string]any{"$link": repomodel.SumRawCID(data).String()},
			"mimeType": modelMimes[op.B%len(modelMimes)], "size": num(len(data)),
		}
	}
	if op.Writes != nil {
		repo, err := w.s.getRepoActorByDid(context.Background(), a.did)
		w.must(err, "load account")
		commit := map[string]any{"cid": repomodel.CID(repo.Root).String(), "rev": repo.Rev}
		var results []any
		for _, wr := range op.Writes {
			rw := a.resolve(wr)
			res := map[string]any{"commit": commit}
			if rw.rec != nil {
				res["uri"], res["cid"] = "at://"+a.did+"/"+rw.path(), rw.rec.cid.String()
			}
			results = append(results, res)
		}
		if op.Kind == "batch" {
			out["commit"], out["results"] = commit, results
		} else {
			out = results[0].(map[string]any)
		}
	}
	body, _ := json.Marshal(out)
	return &reply{code: 200, body: body, json: out}
}
