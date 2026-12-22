package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// Two servers can have the same database for a while: at an update the old one may still
// answer requests when the new one starts. Each has write locks of its own, so only the
// database can tell that the other one has changed a repo.

// otherServer returns a second server on s's database that knows nothing of s.
func otherServer(t *testing.T, s *Server) *Server {
	t.Helper()
	var dialector gorm.Dialector
	if s.db.Client().Name() == "sqlite" {
		var file string
		if err := s.db.Client().Raw("SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&file).Error; err != nil {
			t.Fatal(err)
		}
		dialector = SQLiteDialector(file, false)
	} else {
		conn, err := s.db.Client().DB() // each transaction has a connection to itself anyway
		if err != nil {
			t.Fatal(err)
		}
		dialector = postgres.New(postgres.Config{Conn: conn})
	}
	gdb, err := gorm.Open(dialector, &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if gdb.Name() == "sqlite" {
		conn, err := gdb.DB()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
	}
	two := &Server{db: db.NewDB(gdb), logger: s.logger, config: s.config}
	two.repoman, two.evtman = NewRepoMan(two), two.newTestEvtman(t)
	return two
}

func twoServers(t *testing.T, newServer func(*testing.T) *Server) (one, two *Server, did string) {
	t.Helper()
	one = newServer(t)
	one.logger = discardLogger()
	one.repoman, one.evtman = NewRepoMan(one), one.newTestEvtman(t)
	acct := one.createTestAccount(t, "both.pds.test")
	one.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	// With an empty log each would begin with the number of its own second, and the second one
	// wouldn't send what the first one stores below that.
	if err := one.evtman.AddEvent(t.Context(), identityEvent(acct.Did, "both.pds.test")); err != nil {
		t.Fatal(err)
	}
	return one, otherServer(t, one), acct.Did
}

// wholeRepo reads did's repo as getRepo sends it, and fails unless it is whole and the
// records table says the same.
func wholeRepo(t *testing.T, s *Server, did string) map[string]string {
	t.Helper()
	var car bytes.Buffer
	if err := s.writeRepoCAR(t.Context(), &car, did, ""); err != nil {
		t.Fatalf("reading the repo: %v", err)
	}
	im, err := repocore.ReadImport(t.Context(), car.Bytes(), did)
	if err != nil {
		t.Fatalf("the repo isn't whole: %v", err)
	}
	tree := map[string]string{}
	if err := im.Leaves(func(key string, c cbor.CID) error { tree[key] = c.String(); return nil }); err != nil {
		t.Fatal(err)
	}
	var rows []models.Record
	if err := s.db.Client().Find(&rows, "did = ?", did).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(tree) {
		t.Errorf("%d records in the table and %d in the tree", len(rows), len(tree))
	}
	for _, r := range rows {
		if at := tree[r.Nsid+"/"+r.Rkey]; at != r.Cid {
			t.Errorf("%s/%s is %q in the tree and %s in the table", r.Nsid, r.Rkey, at, r.Cid)
		}
	}
	return tree
}

func postOp(typ OpType, key, text string) Op {
	op := Op{Type: typ, Collection: "app.bsky.feed.post", Rkey: strPtr(key)}
	if typ != OpTypeDelete {
		op.Record = rmPostRecord(text)
	}
	return op
}

// Two servers write to one account at once, each with two clients. Nothing that was
// answered with success is missing, and both send all events in order. Hardly a write gives
// up, though they do nothing else than get in each other's way.
func TestTwoServersWriteToOneAccount(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		for _, pause := range []time.Duration{0, time.Millisecond, 10 * time.Millisecond} {
			t.Run(pause.String(), func(t *testing.T) {
				one, two, did := twoServers(t, newServer)
				var sent [2][]*firehose.Event // each under its server's sequence lock
				for i, s := range []*Server{one, two} {
					s.evtpersister.SetEventBroadcaster(func(e *firehose.Event) { sent[i] = append(sent[i], e) })
				}
				want := map[string]string{}
				var mu sync.Mutex
				var gaveUp atomic.Int64
				var wg sync.WaitGroup
				for i, s := range []*Server{one, two} {
					for client := range 2 {
						wg.Go(func() {
							r := mrand.New(mrand.NewPCG(uint64(i), uint64(client)))
							has := map[string]bool{}
							for n := range 60 {
								key := fmt.Sprintf("s%dc%dk%02d", i, client, r.IntN(20))
								typ := OpTypeCreate
								if has[key] {
									typ = []OpType{OpTypeUpdate, OpTypeDelete}[r.IntN(2)]
								}
								results, err := s.repoman.applyWrites(t.Context(), getRepo(t, s, did), []Op{postOp(typ, key, fmt.Sprint(n))}, nil, nil)
								if errors.Is(err, errHeadMoved) {
									gaveUp.Add(1)
									continue
								}
								if err != nil {
									t.Errorf("%s of %s: %v", typ, key, err)
									return
								}
								has[key] = typ != OpTypeDelete
								mu.Lock()
								if delete(want, "app.bsky.feed.post/"+key); typ != OpTypeDelete {
									want["app.bsky.feed.post/"+key] = *results[0].Cid
								}
								mu.Unlock()
								time.Sleep(pause)
							}
						})
					}
				}
				wg.Wait()
				if n := gaveUp.Load(); n > 24 {
					t.Errorf("%d of 240 writes gave up", n)
				}
				tree := wholeRepo(t, one, did)
				if len(tree) != len(want) {
					t.Errorf("the repo has %d records instead of %d", len(tree), len(want))
				}
				for key, cid := range want {
					if tree[key] != cid {
						t.Errorf("%s is %q instead of %s", key, tree[key], cid)
					}
				}

				for i, s := range []*Server{one, two} {
					if err := s.evtpersister.catchUp(t.Context()); err != nil { // as every second
						t.Fatal(err)
					}
					if len(sent[i]) != 240-int(gaveUp.Load()) {
						t.Errorf("server %d sent %d events", i, len(sent[i]))
					}
					var seq int64
					var rev, data string
					for n, e := range sent[i] {
						c := e.RepoCommit
						if n > 0 && e.Sequence() != seq+1 || c == nil { // an empty log can begin with either's number
							t.Fatalf("server %d sent event %d after %d", i, e.Sequence(), seq)
						}
						if since, prev := c.Since.ValOr(""), c.PrevData.Val().Link; n > 0 && (since != rev || prev != data) {
							t.Fatalf("server %d: event %d builds on %s and not on %s", i, e.Sequence(), since, rev)
						}
						seq, rev, data = e.Sequence(), c.Rev, commitData(t, c.Blocks, c.Commit.Link)
					}
				}
			})
		}
	})
}

// commitData returns the tree of the commit in a #commit's CAR.
func commitData(t *testing.T, car []byte, link string) string {
	t.Helper()
	r, err := carutil.NewReader(bytes.NewReader(car))
	if err != nil {
		t.Fatal(err)
	}
	for {
		b, err := r.Next()
		if err != nil {
			t.Fatalf("the event lacks its commit: %v", err)
		}
		if b.CID.String() == link {
			commit, err := repocore.DecodeCommit(b.Data)
			if err != nil {
				t.Fatal(err)
			}
			return commit.Data.String()
		}
	}
}

// swapOf is the condition that cid is still there.
func swapOf(t *testing.T, cid string) *repoSwap {
	t.Helper()
	swap, err := parseRepoSwap(json.RawMessage(strconv.Quote(cid)), false)
	if err != nil {
		t.Fatal(err)
	}
	return swap
}

// overtaken writes to did on s, and has between run after s has read the head and before
// it stores its commit: the first times that it does so. tries is how often it did.
func overtaken(t *testing.T, s *Server, did string, write Op, swap *repoSwap, skipNoop bool, times int, between func(n int)) (tries int, err error) {
	t.Helper()
	authorize := func(collection, action string) error {
		if tries++; tries <= times {
			between(tries)
		}
		return nil
	}
	_, _, err = s.repoman.applyWritesMode(t.Context(), getRepo(t, s, did), []Op{write}, swap, authorize, skipNoop)
	return tries, err
}

// A write that another server overtakes begins anew, and its conditions are compared with
// what is there now.
func TestWriteBeginsAnew(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		for _, c := range []struct {
			name     string
			write    Op
			other    []Op
			swap     bool // of the commit
			skipNoop bool
			want     string // the error
			cids     map[string]string
			tries    int
		}{
			{name: "another record", write: postOp(OpTypeCreate, "mine", "x"), other: []Op{postOp(OpTypeCreate, "theirs", "y")}, tries: 2},
			{name: "the same record", write: postOp(OpTypeUpdate, "there", "x"), other: []Op{postOp(OpTypeUpdate, "there", "y")}, tries: 2},
			{name: "swapCommit", write: postOp(OpTypeCreate, "mine", "x"), other: []Op{postOp(OpTypeCreate, "theirs", "y")}, swap: true, want: "Commit was at ", tries: 1},
			{name: "swapRecord", write: Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("there"), Record: rmPostRecord("x"), SwapRecord: &repoSwap{}}, other: []Op{postOp(OpTypeUpdate, "there", "y")}, want: "Record was at ", tries: 2},
			{name: "created meanwhile", write: postOp(OpTypeCreate, "both", "x"), other: []Op{postOp(OpTypeCreate, "both", "y")}, want: "already exists", tries: 2},
			{name: "deleted meanwhile", write: postOp(OpTypeUpdate, "there", "x"), other: []Op{postOp(OpTypeDelete, "there", "")}, want: "no record to update", tries: 2},
			{name: "nothing left to delete", write: postOp(OpTypeDelete, "there", ""), other: []Op{postOp(OpTypeDelete, "there", "")}, skipNoop: true, tries: 2},
		} {
			t.Run(c.name, func(t *testing.T) {
				one, two, did := twoServers(t, newServer)
				var ops []Op
				for i := range 40 { // several nodes, and the other server's commit replaces some
					ops = append(ops, postOp(OpTypeCreate, fmt.Sprintf("old%02d", i), fmt.Sprint(i)))
				}
				mustApply(t, one, did, append(ops, postOp(OpTypeCreate, "there", "z"))...)
				var swap *repoSwap
				if c.swap {
					swap = swapOf(t, currentRoot(t, one, did).String())
				}
				if c.write.SwapRecord != nil {
					c.write.SwapRecord = swapOf(t, wholeRepo(t, one, did)["app.bsky.feed.post/there"])
				}
				tries, err := overtaken(t, one, did, c.write, swap, c.skipNoop, 1, func(int) { mustApply(t, two, did, c.other...) })
				if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
					t.Errorf("%v instead of %q", err, c.want)
				}
				if errors.Is(err, errInvalidSwap) != (strings.Contains(c.want, " was at ")) {
					t.Errorf("the client's condition: %v", err)
				}
				if tries != c.tries {
					t.Errorf("%d tries", tries)
				}
				tree := wholeRepo(t, one, did)
				if key := "app.bsky.feed.post/" + *c.write.Rkey; c.want == "" && c.write.Type != OpTypeDelete && tree[key] != recordCID(t, c.write.Record) {
					t.Errorf("%s is %q", key, tree[key])
				}
				if _, ok := tree["app.bsky.feed.post/theirs"]; !ok && *c.other[0].Rkey == "theirs" {
					t.Error("the other server's record is gone")
				}
			})
		}
	})
}

// A write ends if other servers go on overtaking it, and changes nothing.
func TestWriteGivesUp(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		one, two, did := twoServers(t, newServer)
		tries, err := overtaken(t, one, did, postOp(OpTypeCreate, "mine", "x"), nil, false, 1<<30, func(n int) {
			mustApply(t, two, did, postOp(OpTypeCreate, fmt.Sprintf("theirs%03d", n), "y"))
		})
		if !errors.Is(err, errHeadMoved) || tries != writeTries {
			t.Errorf("%d tries: %v", tries, err)
		}
		if tree := wholeRepo(t, one, did); len(tree) != writeTries {
			t.Errorf("%d records: %v", len(tree), tree)
		}
		e, w := newRequestContext("POST", "/", "{}", nil)
		if err := recordWriteError(e, discardLogger(), err); err != nil || w.Code != 500 {
			t.Errorf("%d %s: %v", w.Code, w.Body, err)
		}
		// It isn't held against the account, and nothing is remembered.
		mustApply(t, one, did, postOp(OpTypeCreate, "mine", "x"))
		wholeRepo(t, two, did)
	})
}

// The same for a repo that a write has to repair first, for an account without events, and
// for one that is gone.
func TestWriteBeginsAnewOtherwise(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		t.Run("deactivated", func(t *testing.T) {
			one, two, did := twoServers(t, newServer)
			if err := one.db.Client().Exec("UPDATE repos SET deactivated = true WHERE did = ?", did).Error; err != nil {
				t.Fatal(err)
			}
			if tries, err := overtaken(t, one, did, postOp(OpTypeCreate, "mine", "x"), nil, false, 1, func(int) { mustApply(t, two, did, postOp(OpTypeCreate, "theirs", "y")) }); err != nil || tries != 2 {
				t.Errorf("%d tries: %v", tries, err)
			}
			if tree := wholeRepo(t, one, did); len(tree) != 2 {
				t.Error(tree)
			}
		})
		t.Run("deleted", func(t *testing.T) {
			one, two, did := twoServers(t, newServer)
			_, err := overtaken(t, one, did, postOp(OpTypeCreate, "mine", "x"), nil, false, 1, func(int) {
				if err := two.db.Client().Exec("DELETE FROM repos WHERE did = ?", did).Error; err != nil {
					t.Fatal(err)
				}
			})
			if !errors.Is(err, errRepoGone) {
				t.Error(err)
			}
			var n int64
			if err := two.db.Client().Raw("SELECT (SELECT COUNT(*) FROM records) + (SELECT COUNT(*) FROM event_records WHERE type = ?)", firehose.TypeCommit).Scan(&n).Error; err != nil || n != 0 {
				t.Errorf("%d records and commits are left: %v", n, err)
			}
		})
		t.Run("needs a repair", func(t *testing.T) {
			one := newServer(t)
			one.logger = discardLogger()
			one.repoman, one.evtman = NewRepoMan(one), one.newTestEvtman(t)
			acct := one.createTestAccount(t, "both.pds.test")
			did, two := acct.Did, otherServer(t, one)
			hi, lo := repairKeys()
			l := newLegacyCocoon(t, one, acct)
			l.apply(legacyWrite{path: "app.bsky.feed.post/" + hi, record: post("a")})
			l.apply(legacyWrite{path: "app.bsky.feed.post/" + hi})
			l.apply(legacyWrite{path: "app.bsky.feed.post/" + lo, record: post("b")})
			if check, _ := headCheck(t, one, did); !check.NeedsRepair() {
				t.Fatal("the repo needs no repair")
			}
			if tries, err := overtaken(t, one, did, postOp(OpTypeCreate, "mine", "x"), nil, false, 1, func(int) { mustApply(t, two, did, postOp(OpTypeCreate, "theirs", "y")) }); err != nil || tries != 2 {
				t.Errorf("%d tries: %v", tries, err)
			}
			if tree := wholeRepo(t, one, did); len(tree) != 3 {
				t.Error(tree)
			}
		})
	})
}

// If one commit of a group is overtaken, the others are stored in the same transaction.
func TestGroupWithoutTheOvertaken(t *testing.T) {
	noGroupTime(t)
	one, _, did := twoServers(t, newTestServer)
	dids := []string{did}
	for i := range 4 {
		acct := one.createTestAccount(t, fmt.Sprintf("more%d.pds.test", i))
		one.seedGenesisRepo(t, acct.Did, acct.SigningKey)
		dids = append(dids, acct.Did)
	}
	two := otherServer(t, one)
	p := one.evtpersister
	transactions := 0
	p.AfterPersist = func() { transactions++ }
	var sent []int64
	p.SetEventBroadcaster(func(e *firehose.Event) { sent = append(sent, e.Sequence()) })
	p.Lk.Lock() // so that they all wait
	errs := make([]error, len(dids))
	var wg sync.WaitGroup
	for i, did := range dids {
		wg.Go(func() {
			_, errs[i] = one.repoman.applyWrites(t.Context(), getRepo(t, one, did), []Op{postOp(OpTypeCreate, "mine", "x")}, nil, nil)
		})
		for waiting := -1; waiting < i; time.Sleep(100 * time.Microsecond) { // in this order
			p.queue.mu.Lock()
			if waiting = len(p.queue.waiting) - 1; p.queue.led {
				waiting++
			}
			p.queue.mu.Unlock()
		}
	}
	for _, i := range []int{0, 2, 3} {
		mustApply(t, two, dids[i], postOp(OpTypeCreate, "theirs", "y"))
	}
	p.Lk.Unlock()
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Error(err)
	}
	if transactions < 2 || transactions > 4 { // one with the others, and those that begin anew
		t.Errorf("%d transactions", transactions)
	}
	if len(p.queue.alone) > 0 {
		t.Errorf("%d accounts go alone now", len(p.queue.alone))
	}
	if len(sent) != 8 || slices.Contains(sent, 0) || !slices.IsSorted(sent) || len(slices.Compact(slices.Clone(sent))) != 8 { // those of both servers
		t.Errorf("events were sent with the numbers %d", sent)
	}
	for i, did := range dids {
		if tree, want := wholeRepo(t, one, did), 1+[]int{1, 0, 1, 1, 0}[i]; len(tree) != want {
			t.Errorf("account %d has %d records instead of %d", i, len(tree), want)
		}
	}
}

// gc-repos leaves a repo alone that a server changes meanwhile. Whatever it does, the repo
// stays whole.
func TestGcBesideServer(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		one, two, did := twoServers(t, newServer)
		var ops []Op
		for i := range 60 {
			ops = append(ops, postOp(OpTypeCreate, fmt.Sprintf("old%02d", i), fmt.Sprint(i)))
		}
		mustApply(t, one, did, ops...)
		ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
		defer stop()
		removed, alone, done := int64(0), 0, 0
		var wg sync.WaitGroup
		wg.Go(func() {
			for i := 0; ctx.Err() == nil; i++ {
				if i%2 == 0 { // something to remove
					data := []byte(fmt.Sprint("garbage", i))
					if err := two.db.Client().Create(&models.Block{Did: did, Cid: cbor.ComputeCID(cbor.CodecDagCBOR, data).Bytes(), Value: data}).Error; err != nil {
						t.Error(err)
					}
				}
				switch res := two.repoGcOne(context.Background(), did, false); {
				case res.LeftAlone():
					alone++
				case res.Err != nil:
					t.Error(res.Err)
				default:
					removed, done = removed+res.RemovedBlocks, done+1
				}
			}
		})
		r := mrand.New(mrand.NewPCG(1, 2))
		has := map[string]bool{}
		commits := 0
		for ctx.Err() == nil {
			key := fmt.Sprintf("k%02d", r.IntN(30))
			typ := OpTypeCreate
			if has[key] {
				typ = []OpType{OpTypeUpdate, OpTypeDelete}[r.IntN(2)]
			}
			// Few texts, so that a record comes back whose block was garbage.
			if _, err := one.repoman.applyWrites(t.Context(), getRepo(t, one, did), []Op{postOp(typ, key, fmt.Sprint(r.IntN(3)))}, nil, nil); err != nil {
				t.Fatal(err)
			}
			has[key] = typ != OpTypeDelete
			commits++
			time.Sleep(time.Duration(r.IntN(40)) * time.Millisecond)
		}
		wg.Wait()
		wholeRepo(t, one, did)
		t.Logf("%d commits; gc-repos removed %d blocks in %d runs, and left the repo alone %d times", commits, removed, done, alone)
		if removed == 0 || done == 0 {
			t.Error("gc-repos did nothing")
		}
	})
}

// A commit comes while gc-repos follows the head, which then lacks a block, or before it
// lists the blocks, so those of the commit look like garbage.
func TestGcOvertaken(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		for _, listing := range []bool{false, true} {
			t.Run(map[bool]string{false: "following", true: "listing"}[listing], func(t *testing.T) {
				one, two, did := twoServers(t, newServer)
				mustApply(t, one, did, postOp(OpTypeCreate, "there", "z"))
				data, came := []byte("garbage"), false
				if err := one.db.Client().Create(&models.Block{Did: did, Cid: cbor.ComputeCID(cbor.CodecDagCBOR, data).Bytes(), Value: data}).Error; err != nil {
					t.Fatal(err)
				}
				overtake := func(tx *gorm.DB) {
					if list := tx.Statement.Table == "blocks"; !came && (list || !listing && strings.Contains(tx.Statement.SQL.String(), "value FROM blocks")) {
						came = true
						if list != listing {
							t.Error("too late")
						}
						mustApply(t, one, did, postOp(OpTypeCreate, "meanwhile", "y"))
					}
				}
				calls := watched(two.db.Client()).Callback()
				if err := errors.Join(calls.Query().Before("gorm:query").Register("overtake", overtake), calls.Row().Before("gorm:row").Register("overtake", overtake)); err != nil {
					t.Fatal(err)
				}
				if res := two.repoGcOne(t.Context(), did, false); !came || !res.LeftAlone() || res.RemovedBlocks != 0 {
					t.Errorf("%v: %+v", came, res)
				}
				if tree := wholeRepo(t, one, did); len(tree) != 2 {
					t.Errorf("%d records", len(tree))
				}
				if res := two.repoGcOne(t.Context(), did, false); res.Err != nil || res.RemovedBlocks != 1 {
					t.Errorf("the next time: %+v", res)
				}
				wholeRepo(t, one, did)
			})
		}
	})
}

// An import that another server has begun has blocks that no head leads to yet.
func TestGcBesideImport(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		one, two, did := twoServers(t, newServer)
		mustApply(t, one, did, postOp(OpTypeCreate, "there", "z"))
		data := []byte("imported")
		if err := errors.Join(
			one.db.Client().Create(&models.UnfinishedImport{Did: did}).Error,
			one.db.Client().Create(&models.Block{Did: did, Cid: cbor.ComputeCID(cbor.CodecDagCBOR, data).Bytes(), Value: data}).Error,
		); err != nil {
			t.Fatal(err)
		}
		if res := two.repoGcOne(t.Context(), did, false); !res.LeftAlone() {
			t.Errorf("%+v", res)
		}
		var n int64
		if err := one.db.Client().Raw("SELECT COUNT(*) FROM blocks WHERE did = ? AND rev = ''", did).Scan(&n).Error; err != nil || n != 1 {
			t.Errorf("%d blocks of the import are left: %v", n, err)
		}
	})
}
