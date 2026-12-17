package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/models"
	"gitlab.com/yawning/secp256k1-voi/secec"
)

// TestModelCrash kills a server (SIGKILL) while it writes, and starts again
// on what it left. Everything acknowledged must be there, the database sound,
// and the events in step with the repos. On SQLite it then loses power, too:
// with synchronous=NORMAL the newest commits may go, but only whole, newest
// first.
func TestModelCrash(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		n := 3
		if backend == "postgres" {
			n = 1
		}
		runner := newSeqRunner(t, backend)
		for _, seed := range modelSeeds(t, n) {
			if msg := crash(t, runner, seed); msg != "" {
				t.Fatalf("%s\nrerun, though the timing varies: COCOON_MODEL_SEED=%d go test ./server -run 'TestModelCrash/%s' -count=20", msg, seed, backend)
			}
		}
	})
}

func crash(t *testing.T, runner *seqRunner, seed uint64) string {
	defer fatalFailure(t)
	rnd := modelRand(seed)
	mdb, done := runner.open()
	w := newWorld(t, mdb, 3)
	w.stopEvts()
	if mdb.backend == "sqlite" {
		done() // the last connection to close checkpoints the WAL
	}

	acks, err := runCrashChild(mdb, seed, 1+rnd.IntN(120))
	if err != nil {
		t.Fatal(err)
	}
	if mdb.backend == "postgres" {
		return w.try(func() { afterCrash(t, mdb, acks, true) })
	}

	wal, err := os.ReadFile(mdb.path + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	base, err := os.ReadFile(mdb.path)
	if err != nil {
		t.Fatal(err)
	}
	// Power loss: the WAL is on disk up to some byte.
	lost, missing := make([]int, 6), 0
	for i := range lost {
		cut := rnd.IntN(len(wal) + 1)
		if i == 0 {
			cut = len(wal) // SIGKILL alone loses nothing
		}
		path := filepath.Join(t.TempDir(), "cocoon.db")
		for name, data := range map[string][]byte{path: base, path + "-wal": wal[:cut]} {
			if err := os.WriteFile(name, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		again, err := openModelSQLite(path)
		if err != nil {
			return fmt.Sprintf("opening after losing the WAL past byte %d of %d: %v", cut, len(wal), err)
		}
		msg := w.try(func() { lost[i] = afterCrash(t, again, acks, i == 0) })
		missing += lost[i]
		again.close()
		if msg != "" {
			return fmt.Sprintf("with the WAL cut at byte %d of %d: %s", cut, len(wal), msg)
		}
	}
	t.Logf("seed %d: %d writes acknowledged; losing power cost %v of them", seed, len(acks), lost[1:])
	if len(acks) > 20 && missing == 0 {
		return "no cut of the WAL lost anything: power loss was not tested"
	}
	return ""
}

// afterCrash starts a server on mdb and checks it against its own events and
// the acknowledged writes. Unless all is set, the newest may be missing.
func afterCrash(t *testing.T, mdb *modelDB, acks []raceAck, all bool) (lost int) {
	w := &world{
		t: t, mdb: mdb, plc: &fakePLC{ops: map[string]map[string]any{}}, deleted: map[string]bool{},
		keys: map[string]*secec.PublicKey{}, frames: map[int64][]byte{}, resyncs: true,
	}
	w.live = repomodel.NewConsumer(func(did string) *secec.PublicKey { return w.keys[did] })
	if mdb.backend == "sqlite" {
		w.rows("PRAGMA integrity_check", nil, func(scan func(...any) error) error {
			var s string
			if err := scan(&s); err != nil || s != "ok" {
				return fmt.Errorf("integrity_check: %s %v", s, err)
			}
			return nil
		})
	}
	w.start()
	defer func() { w.stopEvts() }()
	var repos []models.Repo
	w.must(mdb.gdb.Find(&repos).Error, "load accounts")
	for _, repo := range repos {
		a := &mAccount{did: repo.Did}
		w.adopt(a, repo.SigningKey)
		w.login(a)
	}

	// All the events, from the first.
	history := map[string][]raceCommit{}
	w.must(w.s.evtpersister.Playback(context.Background(), 0, func(evt *firehose.Event) error {
		e := w.receive(evt)
		if rep := w.live.Repos[e.DID]; e.Type == "#commit" {
			history[e.DID] = append(history[e.DID], raceCommit{head: rep.Head, rev: rep.Rev, ops: observed(e).ops, recs: cloneCIDs(rep.Records)})
		}
		return nil
	}), "playback")
	w.settle("")
	w.checkAll()

	kept := map[string][]raceAck{}
	for _, ack := range acks {
		if a := w.live.Repos[ack.DID]; !all && ack.Rev > a.Rev {
			lost++
			continue
		}
		kept[ack.DID] = append(kept[ack.DID], ack)
	}
	for did, acks := range kept {
		explainAcks(w, acks, history[did])
	}

	// The server goes on from there.
	for i := range w.accts {
		w.apply(mOp{Kind: "put", Acct: i, Writes: []mWrite{{Action: "put", Key: i, Val: 5}}}, map[string]int{})
		w.apply(mOp{Kind: "delete", Acct: i, Writes: []mWrite{{Action: "delete", Key: i}}}, map[string]int{})
	}
	w.checkAll()
	w.checkStored(0)
	return lost
}

func cloneCIDs(m map[string]repomodel.CID) map[string]repomodel.CID {
	out := make(map[string]repomodel.CID, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

const (
	crashDBEnv      = "COCOON_MODEL_CRASH_DB"
	crashBackendEnv = "COCOON_MODEL_CRASH_BACKEND"
	crashSeedEnv    = "COCOON_MODEL_CRASH_SEED"
)

// runCrashChild runs TestModelCrashChild on mdb in another process, kills it
// after n acknowledged writes, and returns all it acknowledged.
func runCrashChild(mdb *modelDB, seed uint64, n int) ([]raceAck, error) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestModelCrashChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), crashDBEnv+"="+mdb.path, crashBackendEnv+"="+mdb.backend, fmt.Sprintf("%s=%d", crashSeedEnv, seed))
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() { _ = cmd.Process.Kill() }()
	watchdog := time.AfterFunc(time.Minute, func() { _ = cmd.Process.Kill() })
	defer watchdog.Stop()

	var acks []raceAck
	var other []string
	lines := bufio.NewScanner(out)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		line, ok := strings.CutPrefix(lines.Text(), "ACK ")
		if !ok {
			other = append(other, lines.Text())
			continue
		}
		var ack raceAck
		if err := json.Unmarshal([]byte(line), &ack); err != nil {
			break // cut short by the kill
		}
		if acks = append(acks, ack); len(acks) == n {
			_ = cmd.Process.Signal(syscall.SIGKILL)
		}
	}
	_ = cmd.Wait()
	if len(acks) < n {
		return nil, fmt.Errorf("the child stopped after %d writes: %s", len(acks), strings.Join(other, "\n"))
	}
	if mdb.backend == "postgres" {
		// Its backends notice later, and may still be committing.
		for range 500 {
			var left int
			if err := mdb.pool.QueryRow("SELECT COUNT(*) FROM pg_stat_activity WHERE application_name = $1",
				fmt.Sprintf("%s_%d", mdb.path, cmd.Process.Pid)).Scan(&left); err != nil || left == 0 {
				return acks, err
			}
			time.Sleep(10 * time.Millisecond)
		}
		return nil, fmt.Errorf("the killed server's connections stay open")
	}
	return acks, nil
}

// TestModelCrashChild is the server TestModelCrash kills.
func TestModelCrashChild(t *testing.T) {
	path := os.Getenv(crashDBEnv)
	if path == "" {
		t.Skip("run by TestModelCrash")
	}
	open := openModelPostgres
	if os.Getenv(crashBackendEnv) == "sqlite" {
		// Without checkpoints the WAL holds every commit, for the parent to
		// cut. Where a checkpoint has run, SQLite has synced the WAL first.
		open = func(path string) (*modelDB, error) {
			m, err := openModelSQLite(path)
			if err == nil {
				m.pool.SetMaxOpenConns(1)
				err = m.gdb.Exec("PRAGMA wal_autocheckpoint=0").Error
			}
			return m, err
		}
	}
	mdb, err := open(path)
	if err != nil {
		t.Fatal(err)
	}
	var seed uint64
	_, _ = fmt.Sscan(os.Getenv(crashSeedEnv), &seed)
	w := &world{t: t, mdb: mdb, plc: &fakePLC{ops: map[string]map[string]any{}}, keys: map[string]*secec.PublicKey{}}
	w.start()
	r := &racer{world: w, stop: make(chan struct{}), seed: seed}
	var mu sync.Mutex
	r.onAck = func(ack raceAck) {
		line, _ := json.Marshal(ack)
		mu.Lock()
		defer mu.Unlock()
		fmt.Printf("ACK %s\n", line)
	}
	var repos []models.Repo
	if err := mdb.gdb.Find(&repos).Error; err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i, repo := range repos {
		a := &mAccount{did: repo.Did}
		w.adopt(a, repo.SigningKey)
		w.login(a)
		ra := &raceAccount{mAccount: a, token: a.token}
		for j := range 2 {
			r.goRun(&wg, fmt.Sprintf("writer %d %d", i, j), func(rnd *mrand.Rand) { r.writer(rnd, ra, 100_000) })
		}
	}
	wg.Wait()
	if msg := r.fail.Load(); msg != nil {
		t.Fatal(*msg)
	}
}
