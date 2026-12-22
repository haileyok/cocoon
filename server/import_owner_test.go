package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/models"
)

// beside returns a second server on w's database, as there can be at an update. Its
// connections, locks and gates are its own.
func beside(t *testing.T, w *world) *world {
	t.Helper()
	open := openModelSQLite
	if w.mdb.backend == "postgres" {
		open = openModelPostgres
	}
	mdb, err := open(w.mdb.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mdb.close)
	other := &world{t: t, mdb: mdb, plc: w.plc, keys: w.keys}
	other.build()
	return other
}

// A moment is right before the nth run of a statement, from 0.
type moment struct {
	query string
	nth   int
}

// momentsOf returns the first and the last run of each different statement, and every
// 20th of all.
func momentsOf(log []string) (out []moment) {
	runs := map[string]int{}
	for i, query := range log {
		if nth := runs[query]; nth == 0 || i%20 == 0 || soaking() {
			out = append(out, moment{query, nth})
		}
		runs[query]++
	}
	for _, query := range slices.Sorted(maps.Keys(runs)) {
		if last := (moment{query, runs[query] - 1}); !slices.Contains(out, last) {
			out = append(out, last)
		}
	}
	return out
}

// during runs do at a moment on m's connections, whose statements go on once it is done, or
// after a short while in a transaction, as do may have to wait for that. wait waits for do.
// It returns the statements that ran, and whether do did.
func during(m *modelDB, at moment, do func()) (wait func() (log []string, ran bool)) {
	var mu sync.Mutex
	var log []string
	nth, ran, inTx, done := 0, false, false, make(chan struct{})
	set := func(hook func(string)) {
		m.faults.mu.Lock()
		defer m.faults.mu.Unlock()
		m.faults.hook = hook
	}
	set(func(query string) {
		mu.Lock()
		log = append(log, query)
		now := false
		if query == at.query {
			now = nth == at.nth
			nth++
		}
		ran = ran || now
		patience := 10 * time.Second
		if inTx {
			patience = 30 * time.Millisecond
		}
		inTx = query == "BEGIN" || inTx && query != "COMMIT"
		mu.Unlock()
		if now {
			go func() { defer close(done); do() }()
			select {
			case <-done:
			case <-time.After(patience):
			}
		}
	})
	return func() ([]string, bool) {
		set(nil)
		mu.Lock()
		defer mu.Unlock()
		if ran {
			<-done
		}
		return log, ran
	}
}

// Whatever another server does at any moment of an import, or while an import that stopped is
// undone, the account has one whole repo then: the old one, or one whose import was answered
// with success, with all writes that were.
func TestImportBesideAnotherServer(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		runner := newSeqRunner(t, backend)
		for _, undoing := range []bool{false, true} {
			for _, act := range []string{"starts", "writes", "imports"} {
				t.Run(map[bool]string{false: "import", true: "undo"}[undoing]+"/"+act, func(t *testing.T) {
					testImportBeside(t, runner, undoing, act)
				})
			}
		}
	})
}

func testImportBeside(t *testing.T, runner *seqRunner, undoing bool, act string) {
	defer fatalFailure(t)
	mdb, done := runner.open()
	defer done()
	w, a := importWorld(t, mdb)
	defer func() { w.stopEvts() }()
	w.resyncs = true
	other := beside(t, w)
	answers := map[string]int{}
	moments := []moment{{}} // none, for the log of what runs
	for at := 0; at < len(moments); at++ {
		car, recs := w.importCAR(a, mOp{A: 1, Seed: uint64(at)%2 + 11})
		otherCAR, otherRecs := w.importCAR(a, mOp{A: 1, Seed: uint64(at)%2 + 21})
		write, writes := w.writeRequest(a, mOp{Kind: "put", Writes: []mWrite{{Action: "put", Coll: 1, Key: 5, Val: at}}})
		if undoing {
			mdb.faults.arm(20+at%30, faultStop, w.s.imports.stop)
			got := w.session(t.Context(), a, importRequest(car))
			if _, hit := mdb.faults.disarm(); got.code == http.StatusOK {
				w.imported(a, recs) // it stopped after the switch, or had fewer statements
			} else if hit == "" || got.code != http.StatusServiceUnavailable {
				t.Fatalf("an import that should have stopped: %s", got)
			}
			w.stopEvts()
			w.build()
			w.must(w.s.closeUnfinishedImports(t.Context()), "close unfinished imports")
			var err error
			w.evts, w.stopEvts, err = w.s.evtman.Subscribe(context.Background(), "model", nil, nil)
			w.must(err, "subscribe")
		}

		var theirs *reply
		wait := during(mdb, moments[at], func() {
			switch act {
			case "starts":
				if err := other.s.settleImports(t.Context()); err != nil {
					t.Error(err)
				}
			case "writes":
				theirs = other.session(t.Context(), a, write)
			case "imports":
				theirs = other.session(t.Context(), a, importRequest(otherCAR))
			}
		})
		var ours *reply
		if undoing {
			// Not settleImports, which tries again when readers wait.
			unlock := w.s.lockRepoWrite(a.did)
			_, err := w.s.settleImport(t.Context(), a.did)
			unlock()
			if err != nil && (act == "writes" || !errors.Is(err, errImportTaken)) {
				t.Errorf("undoing the import: %v", err)
			}
		} else {
			ours = w.session(t.Context(), a, importRequest(car))
		}
		log, ran := wait()
		if at == 0 {
			moments = append(moments, momentsOf(log)...)
		}
		if ran {
			answers["moments"]++
		}
		where := fmt.Sprintf("before run %d of %.90q", moments[at].nth, moments[at].query)

		// What the account may have now.
		may := []map[string]*mRecord{a.recs}
		if ours != nil {
			answers[fmt.Sprint("ours ", ours.code)]++
			switch {
			case ours.code == http.StatusOK:
				may = []map[string]*mRecord{recs}
			case ours.code != http.StatusConflict || ours.error() != "InvalidSwap":
				t.Fatalf("%s: the import: %s\n%s", where, ours, strings.Join(w.log.lines[max(0, len(w.log.lines)-6):], ""))
			}
		}
		if theirs != nil {
			answers[fmt.Sprint("theirs ", theirs.code)]++
			switch {
			case theirs.code == http.StatusOK && act == "imports":
				if ours == nil || ours.code != http.StatusOK {
					may = nil
				}
				may = append(may, otherRecs)
			case theirs.code == http.StatusOK:
				var head struct{ Rev string }
				w.must(mdb.gdb.Raw("SELECT rev FROM repos WHERE did = ?", a.did).Scan(&head).Error, "load the rev")
				if rev := theirs.json["commit"].(map[string]any)["rev"].(string); rev > head.Rev {
					t.Fatalf("%s: the import went back from %s to %s", where, rev, head.Rev)
				} else if rev != head.Rev {
					break // it came before the import, which replaced it
				}
				for i := range may {
					may[i] = maps.Clone(may[i])
					may[i][writes[0].path()] = writes[0].rec
				}
			case act == "writes" || theirs.code != http.StatusConflict:
				t.Fatalf("%s: the other server: %s", where, theirs)
			}
		}

		for _, s := range []*Server{w.s, other.s} {
			s.openSettled(t.Context())
			if n := len(s.repoGates.gates) + len(s.oldBlocks.gates); n != 0 {
				t.Errorf("%s: %d gates are kept", where, n)
			}
		}
		if n := countWhere(t, w.s, "unfinished_imports", "did = ?", a.did); n != 0 {
			t.Errorf("%s: the import is still noted", where)
		}
		var rows []models.Record
		w.must(mdb.gdb.Find(&rows, "did = ?", a.did).Error, "load the records")
		stored := map[string]string{}
		for _, r := range rows {
			stored[r.Nsid+"/"+r.Rkey] = r.Cid
		}
		found := false
		for _, recs := range may {
			if maps.EqualFunc(recs, stored, func(r *mRecord, cid string) bool { return r.cid.String() == cid }) {
				a.recs, found = recs, true
				break
			}
		}
		if !found {
			t.Fatalf("%s, answered %v and %v: the account has %d records that nobody wrote like this", where, ours, theirs, len(rows))
		}
		var repo models.Repo
		w.must(mdb.gdb.First(&repo, "did = ?", a.did).Error, "load the repo")
		root, err := repomodel.CIDFromBytes(repo.Root)
		w.must(err, "parse the head")
		if root != a.root {
			a.broken, a.leftovers = false, false
			for c, b := range a.blobs {
				b.untethered = b.untethered && a.refCount(c) == 0
			}
			w.syncHead(a)
		}
		// The other server's events aren't followed here, and an import sends none.
		w.collect()
		w.pending = nil
		w.must(w.s.evtpersister.Playback(t.Context(), 0, func(evt *firehose.Event) (err error) {
			w.frames[evt.Sequence()], err = frameOf(evt)
			return err
		}), "playback")
		a.silent = false
		live := w.live.Repos[a.did]
		live.Head, live.Rev, live.Records = a.root, a.rev, nil // checkAll fetches the repo
		if msg := w.try(w.checkAll); msg != "" {
			t.Fatalf("%s, answered %v and %v: %s", where, ours, theirs, msg)
		}
		onlyRepo(t, a, other.get("com.atproto.sync.getRepo", "did", a.did).body, a.recs)
		if t.Failed() {
			break
		}
	}
	t.Log(answers)
	if answers["moments"] < len(moments)/2 || !undoing && (answers["ours 200"] < 2 || answers["ours 409"] == 0) {
		t.Errorf("%d moments, %v", len(moments), answers)
	}
}

// One statement of an import fails, whichever it is, and there is no other server. The old
// repo is back when the client has its answer, and can be read at once.
func TestFailedImportIsOverAtOnce(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		w, a := importWorld(t, mdb)
		defer func() { w.stopEvts() }()
		failed := 0
		for n := 0; ; n++ {
			car, recs := w.importCAR(a, mOp{A: 1, Seed: uint64(n) + 11})
			mdb.faults.arm(n, faultError, nil)
			got := w.session(t.Context(), a, importRequest(car))
			_, failing := mdb.faults.disarm()
			if got.code == 200 {
				w.imported(a, recs)
			} else if failed++; got.code == 409 {
				t.Errorf("%.90q failed: %s", failing, got)
			}
			if gates := len(w.s.repoGates.gates); gates != 0 {
				t.Errorf("%.90q failed: %d gates are kept", failing, gates)
			}
			if got.code == 200 && failing != "" { // the old repo's blocks can be left for later
				w.must(w.s.settleImports(t.Context()), "settle imports")
			}
			w.checkAll()
			if t.Failed() || failing == "" {
				break
			}
		}
		if failed < 20 {
			t.Errorf("%d imports failed", failed)
		}
	})
}

// An import that finds another head before it has begun leaves nothing to wait for.
func TestImportOvertakenAtItsBegin(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		w, a := importWorld(t, mdb)
		defer func() { w.stopEvts() }()
		other := beside(t, w)
		car, _ := w.importCAR(a, mOp{A: 1, Seed: 11})
		write, _ := w.writeRequest(a, mOp{Kind: "put", Writes: []mWrite{{Action: "put", Coll: 1, Key: 5}}})
		var theirs *reply
		wait := during(mdb, moment{query: "BEGIN"}, func() {
			theirs = other.session(t.Context(), a, write)
		})
		got := w.session(t.Context(), a, importRequest(car))
		if _, hit := wait(); !hit || theirs.code != 200 || got.code != 409 {
			t.Fatalf("the import: %s, the other's write: %s", got, theirs)
		}
		if gates := len(w.s.repoGates.gates); gates != 0 {
			t.Errorf("%d gates are kept", gates)
		}
		if n := countWhere(t, w.s, "unfinished_imports", "1 = 1"); n != 0 {
			t.Errorf("%d imports are noted", n)
		}
	})
}

// Another server has stored blocks of an import when this one takes the repo over, with an
// earlier rev and the same blocks. None may be newer than the head then, or every export
// with since sends it.
func TestImportTakesOverLaterBlocks(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		w, a := importWorld(t, mdb)
		defer func() { w.stopEvts() }()
		other := beside(t, w)
		car, recs := w.importCAR(a, mOp{A: 1, Seed: 11})
		stored, ours, theirs := make(chan struct{}), make(chan struct{}), make(chan *reply)
		var once, start sync.Once
		other.mdb.faults.hook = func(query string) {
			if strings.HasPrefix(query, "SELECT nsid, rkey") { // the blocks are there, and the records come next
				once.Do(func() { close(stored); <-ours })
			}
		}
		mdb.faults.mu.Lock()
		mdb.faults.hook = func(query string) {
			if query == "BEGIN" {
				start.Do(func() { // this server's import is signed by now
					go func() { theirs <- other.session(t.Context(), a, importRequest(car)) }()
					<-stored
				})
			}
		}
		mdb.faults.mu.Unlock()
		got := w.session(t.Context(), a, importRequest(car))
		close(ours)
		if lost := <-theirs; got.code != 200 || lost.code != 409 {
			t.Fatalf("this server's import: %s, the other's: %s", got, lost)
		}
		w.imported(a, recs)
		w.checkAll()
	})
}

const (
	importKilledDB = "COCOON_IMPORT_KILLED_DB"
	importKilledAt = "COCOON_IMPORT_KILLED_AT"
)

// A server is killed before some statement of an import. The next one goes back at once: it
// can't know that nobody works on the import any more, and doesn't wait to find out.
func TestImportKilled(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		w, a := importWorld(t, mdb)
		defer func() { w.stopEvts() }()
		path := filepath.Join(t.TempDir(), "import.car")
		undone, kept := 0, 0
		for at := 3; kept < 2; at += 8 {
			car, recs := w.importCAR(a, mOp{A: 1, Seed: uint64(at)%2 + 11})
			w.must(os.WriteFile(path, car, 0o600), "write the CAR")
			cmd := exec.Command(os.Args[0], "-test.run=^TestImportKilledChild$", "-test.count=1")
			cmd.Env = append(os.Environ(), importKilledDB+"="+strings.Join([]string{backend, mdb.path, a.did, path}, "|"), fmt.Sprintf("%s=%d", importKilledAt, at))
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if err != nil && (!errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL) {
				t.Fatalf("killed at statement %d: %v\n%s", at, err, out)
			}
			noted := countWhere(t, w.s, "unfinished_imports", "did = ? AND NOT switched", a.did) != 0
			start := time.Now()
			w.restart()
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("killed at statement %d: the next start took %v", at, took)
			}
			var root []byte
			w.must(mdb.gdb.Raw("SELECT root FROM repos WHERE did = ?", a.did).Row().Scan(&root), "load the head")
			if string(root) != string(a.root) {
				w.imported(a, recs)
				kept++
			} else if noted {
				undone++
			}
			if n := countWhere(t, w.s, "unfinished_imports", "did = ?", a.did); n != 0 {
				t.Errorf("killed at statement %d: the import is still noted", at)
			}
			if msg := w.try(w.checkAll); msg != "" {
				t.Fatalf("killed at statement %d: %s", at, msg)
			}
		}
		t.Logf("%d imports undone", undone)
		if undone < 3 {
			t.Errorf("only %d imports were undone", undone)
		}
	})
}

// TestImportKilledChild is the server that TestImportKilled has killed.
func TestImportKilledChild(t *testing.T) {
	args := strings.Split(os.Getenv(importKilledDB), "|")
	if len(args) != 4 {
		t.Skip("run by TestImportKilled")
	}
	open := openModelSQLite
	if args[0] == "postgres" {
		open = openModelPostgres
	}
	mdb, err := open(args[1])
	if err != nil {
		t.Fatal(err)
	}
	car, err := os.ReadFile(args[3])
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, mdb: mdb, plc: &fakePLC{}}
	w.build()
	acct, err := w.s.getRepoActorByDid(t.Context(), args[2])
	if err != nil {
		t.Fatal(err)
	}
	at, _ := strconv.Atoi(os.Getenv(importKilledAt))
	mdb.faults.arm(at, faultStop, func() { _ = syscall.Kill(os.Getpid(), syscall.SIGKILL); select {} })
	if err := w.s.importRepo(t.Context(), acct, car); err != nil {
		t.Fatal(err)
	}
}
