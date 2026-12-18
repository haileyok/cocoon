package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	mrand "math/rand/v2"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

func newPost(key, text string) Op {
	return Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &key, Record: rmPostRecord(text)}
}

func dropPost(key string) Op {
	return Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: &key}
}

// newCheckServer is a server that can write, on the database of newServer, and what
// it logs.
func newCheckServer(t *testing.T, newServer func(*testing.T) *Server) (*Server, *serverLog) {
	s := newServer(t)
	log := &serverLog{}
	s.logger = slog.New(slog.NewTextHandler(log, nil))
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	return s, log
}

// newUncheckedRepo is an account with n posts, some of them alike, as an older
// version leaves it.
func newUncheckedRepo(t *testing.T, s *Server, name string, n int) string {
	t.Helper()
	acct := s.createTestAccount(t, name+".pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	for from := 0; from < n; from += 200 {
		var ops []Op
		for i := from; i < min(from+200, n); i++ {
			ops = append(ops, newPost(fmt.Sprintf("%04d", i), fmt.Sprint(i%(n/2+1))))
		}
		mustApply(t, s, acct.Did, ops...)
	}
	forgetCheck(t, s, acct.Did)
	return acct.Did
}

func forgetCheck(t *testing.T, s *Server, did string) {
	t.Helper()
	if err := s.db.Client().Exec("DELETE FROM repeated_records WHERE did = ?", did).Error; err != nil {
		t.Fatal(err)
	}
	uncheck(t, s, did)
}

func listUnchecked(t *testing.T, s *Server) []string {
	t.Helper()
	var dids []string
	if err := s.db.Raw(t.Context(), uncheckedReposQuery, nil).Scan(&dids).Error; err != nil {
		t.Fatal(err)
	}
	return dids
}

func sameDids(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func TestCheckRepos(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s, log := newCheckServer(t, newServer)
		good := []string{newUncheckedRepo(t, s, "large", 300), newUncheckedRepo(t, s, "small", 3), newUncheckedRepo(t, s, "empty", 0)}
		older := newUncheckedRepo(t, s, "older", 50)
		checkedAt := getRepo(t, s, older).Rev
		mustApply(t, s, older, newPost("new", "new"))
		if err := s.db.Client().Exec("UPDATE repos SET checked_rev = ? WHERE did = ?", checkedAt, older).Error; err != nil {
			t.Fatal(err)
		}
		good = append(good, older)

		broken := s.createTestAccount(t, "broken.pds.test")
		untrimmedFixture(t, s, broken, 1, 3)
		damaged := newUncheckedRepo(t, s, "damaged", 300)
		check, _ := headCheck(t, s, damaged)
		lost := check.Nodes[len(check.Nodes)-1]
		if err := s.db.Client().Exec("DELETE FROM blocks WHERE did = ? AND cid = ?", damaged, lost.Bytes()).Error; err != nil || len(check.Nodes) < 10 {
			t.Fatalf("a tree of %d nodes, %v", len(check.Nodes), err)
		}
		checked := newUncheckedRepo(t, s, "checked", 5)
		mustApply(t, s, checked, newPost("new", "new"))
		norepo := s.createTestAccount(t, "norepo.pds.test") // older versions left its rev NULL
		if err := s.db.Client().Exec("UPDATE repos SET rev = NULL WHERE did = ?", norepo.Did).Error; err != nil {
			t.Fatal(err)
		}

		listed := listUnchecked(t, s)
		if want := append([]string{broken.Did, damaged}, good...); !sameDids(listed, want) {
			t.Fatalf("%v are unchecked, want %v", listed, want)
		}
		if !slices.IsSortedFunc(listed, func(a, b string) int { return strings.Compare(getRepo(t, s, b).Rev, getRepo(t, s, a).Rev) }) {
			t.Errorf("%v are not in the order of their revs, the newest first", listed)
		}

		states := func() map[string]any {
			m := map[string]any{}
			for _, did := range append([]string{broken.Did, damaged, checked}, good...) {
				m[did] = importState(t, s, did)
			}
			return m
		}
		before := states()
		if err := s.checkRepos(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(states(), before) {
			t.Error("a check changed more than checked_rev")
		}
		for _, did := range good {
			checkLinks(t, s, did)
		}
		if left, want := listUnchecked(t, s), []string{broken.Did, damaged}; !sameDids(left, want) {
			t.Errorf("%v are still unchecked, want %v", left, want)
		}
		if errs := log.errors(100); strings.Count(errs, "\n") != 1 || !strings.Contains(errs, damaged) || !strings.Contains(errs, lost.String()) {
			t.Errorf("logged %q, want one error with %s and %s", errs, damaged, lost)
		}
		if out := strings.Join(log.lines, ""); strings.Count(out, "level=INFO") != 2 || !strings.Contains(out, "repos=6") || !strings.Contains(out, "repos=4 leftToTheirNextWrites=2") {
			t.Errorf("logged %q", out)
		}

		// The next write repairs what it can and tells the relays.
		mustApply(t, s, broken.Did, newPost("znew", "new"))
		if check, repo := headCheck(t, s, broken.Did); check.NeedsRepair() || repo.CheckedRev != repo.Rev {
			t.Errorf("not repaired: %v, checked at %q", check.Problems(), repo.CheckedRev)
		}
	})
}

// onBlockLookup calls do once, before a check looks up the first nodes that it
// didn't find in the last commit.
func onBlockLookup(t *testing.T, s *Server, do func()) (called *bool) {
	t.Helper()
	called = new(bool)
	if err := watched(s.db.Client()).Callback().Row().Before("gorm:row").Register("test:on_block_lookup", func(tx *gorm.DB) {
		if sql := tx.Statement.SQL.String(); !*called && strings.HasPrefix(sql, "SELECT cid, value FROM blocks") && strings.Contains(sql, "cid IN") {
			*called = true
			do()
		}
	}); err != nil {
		t.Fatal(err)
	}
	return called
}

// A commit that deletes blocks while they are being read is no damage, and what was
// read before it isn't stored after it.
func TestCheckRepoDuringAWrite(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		var all []Op
		for i := range 600 {
			all = append(all, dropPost(fmt.Sprintf("%04d", i)))
		}
		deleteAll := func(t *testing.T, s *Server, did string) {
			for ops := range slices.Chunk(all, 200) {
				mustApply(t, s, did, ops...)
			}
		}
		for name, write := range map[string]func(t *testing.T, s *Server, did string){
			"small":      func(t *testing.T, s *Server, did string) { mustApply(t, s, did, all[0], newPost("a", "0")) },
			"delete all": deleteAll,
			"delete all, by an older version": func(t *testing.T, s *Server, did string) {
				deleteAll(t, s, did)
				forgetCheck(t, s, did)
			},
			"account": func(t *testing.T, s *Server, did string) {
				for _, table := range []string{"repos", "blocks"} {
					if err := s.db.Client().Exec("DELETE FROM "+table+" WHERE did = ?", did).Error; err != nil {
						t.Error(err)
					}
				}
			},
		} {
			t.Run(name, func(t *testing.T) {
				s, log := newCheckServer(t, newServer)
				did := newUncheckedRepo(t, s, "a", 600)
				var after models.Repo
				called := onBlockLookup(t, s, func() {
					write(t, s, did)
					s.db.Client().Find(&after, "did = ?", did)
				})
				if ok, err := s.repoman.checkRepo(t.Context(), did); !ok || err != nil {
					t.Fatalf("got %t, %v", ok, err)
				}
				if !*called {
					t.Fatal("the check looked nothing up")
				}
				if out := strings.Join(log.lines, ""); strings.Contains(out, "level=ERROR") || strings.Contains(out, "level=WARN") {
					t.Errorf("logged %q", out)
				}
				if name == "account" {
					return
				}
				if now := getRepo(t, s, did); now.Rev != after.Rev || now.CheckedRev != after.CheckedRev {
					t.Errorf("the check left the repo at %s, checked at %q; the write left it at %s, %q", now.Rev, now.CheckedRev, after.Rev, after.CheckedRev)
				}
				mustApply(t, s, did, newPost("last", "last"))
				checkLinks(t, s, did)
			})
		}
	})
}

// A check stores nothing while someone else changes the repo. On PostgreSQL the two
// could wait for each other's rows.
func TestCheckRepoWaitsToStore(t *testing.T) {
	s, _ := newCheckServer(t, newTestServer)
	did := newUncheckedRepo(t, s, "a", 5)
	unlock := sync.OnceFunc(s.lockRepoWrite(did))
	defer unlock()
	done := make(chan error, 1)
	go func() {
		ok, err := s.repoman.checkRepo(context.Background(), did)
		if err == nil && !ok {
			err = errors.New("left to the next write")
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the check was done while the repo was locked, with %v", err)
	case <-time.After(200 * time.Millisecond):
		if got := getRepo(t, s, did).CheckedRev; got != "" {
			t.Errorf("the check stored %q while the repo was locked", got)
		}
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	checkLinks(t, s, did)
}

// A check that an import interrupts reads the repo that came with it.
func TestCheckRepoDuringAnImport(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s, log := newCheckServer(t, newServer)
		acct := s.createTestAccount(t, "alice.pds.test")
		s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
		fill := func(text string) {
			for from := range 3 {
				var ops []Op
				for i := range 200 {
					op := newPost(fmt.Sprintf("%04d", from*200+i), fmt.Sprint(text, i%150))
					op.Type, op.Upsert = OpTypeUpdate, true
					ops = append(ops, op)
				}
				mustApply(t, s, acct.Did, ops...)
			}
		}
		fill("imported")
		var car bytes.Buffer
		if err := s.writeRepoCAR(t.Context(), &car, acct.Did, ""); err != nil {
			t.Fatal(err)
		}
		fill("other")
		forgetCheck(t, s, acct.Did)

		was := getRepo(t, s, acct.Did).Rev
		var imported models.Repo
		called := onBlockLookup(t, s, func() {
			if code, body := callImportRepo(t, s, acct, &car); code != 200 {
				t.Errorf("import: %d %s", code, body)
			}
			imported = getRepo(t, s, acct.Did)
		})
		if ok, err := s.repoman.checkRepo(t.Context(), acct.Did); !ok || err != nil || !*called {
			t.Fatalf("got %t, %v; looked up: %t", ok, err, *called)
		}
		if now := getRepo(t, s, acct.Did); imported.Rev == was || imported.CheckedRev == imported.Rev || now.Rev != imported.Rev {
			t.Fatalf("the import went from %s to %s, checked at %q, and the check left it at %s", was, imported.Rev, imported.CheckedRev, now.Rev)
		}
		checkLinks(t, s, acct.Did)
		if errs := log.errors(5); errs != "" {
			t.Error(errs)
		}
	})
}

// Checks and writes run beside each other, and the counts stay right.
func TestCheckReposBesideWrites(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s, log := newCheckServer(t, newServer)
		var dids []string
		for i := range 4 {
			dids = append(dids, newUncheckedRepo(t, s, fmt.Sprintf("user%d", i), 100))
		}
		stop := time.Now().Add(3 * time.Second)
		var writers, checker sync.WaitGroup
		var mu sync.Mutex
		writes, checks := 0, 0
		for i, did := range dids {
			writers.Go(func() {
				r := mrand.New(mrand.NewPCG(uint64(i), 1))
				there := map[string]bool{}
				for i := range 100 {
					there[fmt.Sprintf("%04d", i)] = true
				}
				for time.Now().Before(stop) && !t.Failed() {
					var ops []Op
					for _, i := range r.Perm(150)[:1+r.IntN(40)] {
						if key := fmt.Sprintf("%04d", i); there[key] {
							ops = append(ops, dropPost(key))
							delete(there, key)
						} else {
							ops = append(ops, newPost(key, fmt.Sprint(r.IntN(20))))
							there[key] = true
						}
					}
					urepo, err := s.getRepoActorByDid(context.Background(), did)
					if err == nil {
						_, err = s.repoman.applyWrites(context.Background(), urepo.Repo, ops, nil, nil)
					}
					if err != nil {
						t.Error(err)
						return
					}
					mu.Lock()
					writes++
					mu.Unlock()
				}
			})
		}
		done := make(chan struct{})
		checker.Go(func() {
			for {
				for _, did := range dids {
					select {
					case <-done:
						return
					default:
					}
					if err := s.db.Exec(context.Background(), "UPDATE repos SET checked_rev = '' WHERE did = ?", nil, did).Error; err != nil {
						t.Error(err)
						return
					}
					if ok, err := s.repoman.checkRepo(context.Background(), did); !ok || err != nil {
						t.Errorf("checking %s: %t, %v", did, ok, err)
						return
					}
					checks++
				}
			}
		})
		writers.Wait()
		close(done)
		checker.Wait()
		for _, did := range dids {
			mustApply(t, s, did, newPost("last", "last"))
			checkLinks(t, s, did)
		}
		if errs := log.errors(5); errs != "" {
			t.Error(errs)
		}
		if writes < 20 || checks < 20 {
			t.Errorf("%d writes and %d checks: that tests little", writes, checks)
		}
		t.Logf("%d writes, %d checks", writes, checks)
	})
}

// A start without unchecked repos reads nothing for the others.
func TestUncheckedReposHaveAnIndex(t *testing.T) {
	s, did := newApplyWritesServer(t)
	mustApply(t, s, did, newPost("one", "one"))
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if plan := sqliteQueryPlan(t, s, uncheckedReposQuery); !strings.Contains(plan, "idx_repos_unchecked") || strings.Contains(plan, "TEMP B-TREE") {
		t.Errorf("a start reads every account: %s", plan)
	}
	if left := listUnchecked(t, s); len(left) != 0 {
		t.Errorf("%v count as unchecked after a write", left)
	}
}

// The server checks the repos by itself, and ends that with itself.
func TestServeChecksRepos(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		t.Run(fmt.Sprintf("stopped=%t", stopped), func(t *testing.T) {
			s, log := newCheckServer(t, newTestServer)
			want := map[string]bool{}
			for i := range 20 {
				want[newUncheckedRepo(t, s, fmt.Sprintf("user%d", i), 200)] = true
			}
			s.echo = echo.New()
			s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			served := make(chan error, 1)
			go func() { served <- s.Serve(ctx) }()
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
				left := len(listUnchecked(t, s))
				if left == 0 || stopped && left < len(want) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%d repos are still unchecked: %s", left, log.errors(5))
				}
			}
			start := time.Now()
			cancel()
			if err := <-served; err != nil {
				t.Error(err)
			}
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("stopping took %s", took)
			}
			if errs := log.errors(5); errs != "" {
				t.Error(errs)
			}
			left := listUnchecked(t, s)
			if stopped && len(left) == 0 {
				t.Error("everything was checked before the stop: nothing was tested")
			}
			for did := range maps.Keys(want) {
				if !slices.Contains(left, did) {
					checkLinks(t, s, did)
				}
			}
			s.stopSpaceWorkers()
		})
	}
}

// A check that is stopped goes on with the next start where it was. It logs its two
// lines, however long its queries take, and nothing about one that a stop interrupts.
func TestCheckReposStopsAndGoesOn(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s, log := newCheckServer(t, newServer)
		for _, name := range []string{"a", "b", "c"} {
			newUncheckedRepo(t, s, name, 300)
		}
		listed := listUnchecked(t, s)
		s.db.Client().Logger = gormlogger.NewSlogLogger(s.logger, gormlogger.Config{SlowThreshold: 1, LogLevel: gormlogger.Warn})
		cb := watched(s.db.Client()).Callback()
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		checked, read := 0, map[string]bool{}
		if err := cb.Raw().After("gorm:raw").Register("test:stop", func(tx *gorm.DB) {
			if strings.HasPrefix(tx.Statement.SQL.String(), "UPDATE repos SET checked_rev") {
				checked++
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err := cb.Row().Before("gorm:row").Register("test:stop", func(tx *gorm.DB) {
			if strings.Contains(tx.Statement.SQL.String(), "FROM blocks") {
				read[fmt.Sprint(tx.Statement.Vars[0])] = true
				if checked == 1 {
					stop()
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		logged := func() []string {
			defer func() { log.lines = nil }()
			return slices.Clone(log.lines)
		}
		if err := s.checkRepos(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("a stopped check returned %v", err)
		}
		if out := logged(); len(out) != 1 || !strings.Contains(out[0], "repos=3") {
			t.Errorf("a stopped check logged %q", out)
		}
		if left := listUnchecked(t, s); !slices.Equal(left, listed[1:]) {
			t.Fatalf("%v are unchecked after a stop during the second of %v", left, listed)
		}
		logged()
		clear(read)
		if err := s.checkRepos(t.Context()); err != nil {
			t.Fatal(err)
		}
		if out := logged(); len(out) != 2 || !strings.Contains(out[0], "repos=2") || !strings.Contains(out[1], "repos=2 leftToTheirNextWrites=0") {
			t.Errorf("the next check logged %q", out)
		}
		if left := listUnchecked(t, s); len(left) != 0 || read[listed[0]] || len(read) != 2 {
			t.Errorf("the next check read %v and left %v of %v", read, left, listed)
		}
	})
}
