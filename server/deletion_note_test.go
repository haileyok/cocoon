package server

import (
	"fmt"
	"slices"
	"testing"

	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/models"
)

// Two servers finish the deletion of an account, and one of them is slow. At any moment of
// that the other one is done and the account comes back. It keeps all that it writes then.
// If it is deleted once more, the slow server doesn't pass that deletion off as done.
func TestDeletionBesideAnotherServer(t *testing.T) {
	batch := accountDeletionBatch
	accountDeletionBatch = 3
	t.Cleanup(func() { accountDeletionBatch = batch })
	eachBackend(t, func(t *testing.T, backend string) {
		runner := newSeqRunner(t, backend)
		for _, again := range []bool{false, true} {
			t.Run(map[bool]string{false: "returns", true: "is deleted again"}[again], func(t *testing.T) {
				testDeletionBeside(t, runner, again)
			})
		}
	})
}

func testDeletionBeside(t *testing.T, runner *seqRunner, again bool) {
	defer fatalFailure(t)
	mdb, done := runner.open()
	defer done()
	w := newWorld(t, mdb, 1)
	defer func() { w.stopEvts() }()
	slow := beside(t, w)
	fill := func(did string) *mAccount {
		a := w.addAccount(did)
		at := slices.Index(w.accts, a)
		for i := range modelBlobs() {
			w.apply(mOp{Kind: "upload", Acct: at, A: i}, map[string]int{})
		}
		for i := range 6 {
			w.apply(mOp{Kind: "put", Acct: at, Writes: []mWrite{{Action: "put", Coll: i % 3, Key: i + 6, Val: i % 4, Blobs: []int{i % 3}}}}, map[string]int{})
		}
		return a
	}
	unlink := func(a *mAccount) {
		w.must(w.s.unlinkAccount(t.Context(), a.did, &models.Repo{}, nil), "delete the account")
		w.accts = slices.DeleteFunc(w.accts, func(b *mAccount) bool { return b == a })
		w.deleted[a.did] = true
		w.forgetFrames(func(e *repomodel.Event) bool { return e.DID == a.did })
		w.expectEvents([]mEvent{{typ: "#account", did: a.did, status: "deleted"}})
	}
	ran := 0
	moments := []moment{{}}
	for i := 0; i < len(moments); i++ {
		a := fill("")
		unlink(a)
		where := fmt.Sprintf("before run %d of %.90q", moments[i].nth, moments[i].query)
		failure := ""
		wait := during(slow.mdb, moments[i], func() {
			failure = w.try(func() {
				w.must(w.s.finishAccountDeletion(t.Context(), a.did), "finish the deletion")
				back := fill(a.did)
				if again {
					unlink(back)
				}
			})
		})
		if err := slow.s.finishAccountDeletion(t.Context(), a.did); err != nil {
			t.Fatalf("%s: the slow server: %v", where, err)
		}
		log, hit := wait()
		if i == 0 {
			moments = append(moments, momentsOf(log)...)
		}
		if hit {
			ran++
		}
		if failure != "" {
			t.Fatalf("%s: %s", where, failure)
		}
		w.must(w.s.finishAccountDeletions(t.Context()), "finish what is left")
		if msg := w.try(w.checkAll); msg != "" {
			t.Fatalf("%s: %s", where, msg)
		}
		if !hit || again {
			for _, table := range []string{"blocks", "records", "public_blob_refs", "public_blob_indices", "blobs", "repeated_records"} {
				if n := countWhere(t, w.s, table, "did = ?", a.did); n != 0 {
					t.Errorf("%s: %s has %d rows of the deleted account", where, table, n)
				}
			}
		}
		if t.Failed() {
			break
		}
	}
	if ran < len(moments)/2 || ran < 20 {
		t.Errorf("%d of %d moments", ran, len(moments))
	}
	t.Log(ran, "moments")
}
