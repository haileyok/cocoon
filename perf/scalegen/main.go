// Command scalegen makes a server's worth of accounts, and writes them straight
// into the stores of cocoon and of the reference PDS: the same accounts, keys,
// records and commits in both. Through the API, 100,000 accounts with 300
// records each would take days.
//
//	scalegen make -base DIR -out DIR -name 2k -accounts 2000
//
// DIR in -base has a state directory of each server, cocoon and ref, as left by
// a first start without accounts, and store.sqlite, an empty account store of
// the reference. -out gets the snapshots cocoon-NAME and ref-NAME. See
// perf/scale.sh, which does all of this, and perf/README.md.
package main

import (
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/internal/password"
)

// Both servers are always started with these names, by run-cocoon.sh and
// run-ref.sh with the default port.
const (
	cocoonServiceDID = "did:web:localhost%3A2583"
	cocoonEndpoint   = "https://localhost:2583"
	refServiceDID    = "did:web:pds.perf.test"
	refEndpoint      = "https://pds.perf.test"
)

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: scalegen make|plan|check|spaces|retime|replay ...")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "make":
		err = runMake(os.Args[2:], true)
	case "plan":
		err = runMake(os.Args[2:], false)
	case "check":
		err = runCheck(os.Args[2:])
	case "spaces":
		err = runSpaces(os.Args[2:])
	case "retime":
		err = runRetime(os.Args[2:])
	case "replay":
		err = runReplay(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

func runMake(args []string, write bool) error {
	p := params{Now: time.Now().UTC().Truncate(time.Microsecond)}
	fs := flag.NewFlagSet("make", flag.ExitOnError)
	base := fs.String("base", "", "directory with the empty states")
	out := fs.String("out", "", "directory for the snapshots")
	name := fs.String("name", "", "cocoon-NAME and ref-NAME are written")
	workers := fs.Int("workers", runtime.GOMAXPROCS(0), "accounts written at the same time")
	cache := fs.Int("cache-mb", 16384, "SQLite's page cache for cocoon's database")
	limit := fs.Float64("write-mb", 0, "most MB to write to disk a second (0: no limit)")
	fs.IntVar(&p.Accounts, "accounts", 2000, "")
	fs.Uint64Var(&p.Seed, "seed", 1, "")
	fs.Float64Var(&p.MedianRecords, "median", 10, "records that half of the accounts stay below")
	fs.Float64Var(&p.Sigma, "sigma", 2.608, "of the lognormal distribution of records; the mean is median*exp(sigma^2/2)")
	fs.IntVar(&p.MaxRecords, "max-records", 200_000, "")
	fs.IntVar(&p.BigFrom, "big-from", 50_000, "records from which an account is of kind big")
	fs.IntVar(&p.HistoryDays, "history-days", 900, "age of the oldest account")
	fs.IntVar(&p.EventHours, "event-hours", 48, "how far back the event logs go; both servers keep 72, so a set can wait for a day")
	fs.Float64Var(&p.ImportShare, "import-share", 0.1, "accounts of 5 records and more that were moved here with their records")
	fs.IntVar(&p.DeletePercent, "delete-percent", 4, "likes, follows, reposts and blocks that are undone; half as many posts")
	fs.Float64Var(&p.AvatarShare, "avatar-share", 0.4, "")
	fs.IntVar(&p.ImagesPerMille, "images-per-mille", 10, "posts with an image")
	fs.IntVar(&p.BlobKB, "blob-kb", 60, "mean size of a blob")
	fs.Float64Var(&p.PrefsShare, "prefs-share", 0.5, "accounts with saved preferences")
	_ = fs.Parse(args)
	m := newModel(p)
	m.describe()
	if !write {
		return nil
	}
	if *base == "" || *out == "" || *name == "" {
		return fmt.Errorf("-base, -out and -name are required")
	}
	if err := throttleWrites(*limit); err != nil {
		return err
	}
	return m.make(*base, filepath.Join(*out, "cocoon-"+*name), filepath.Join(*out, "ref-"+*name), *workers, *cache)
}

// describe prints the shape of the population.
func (m *model) describe() {
	sizes := make([]int, len(m.accts))
	total, imported, active := 0, 0, 0
	for i := range m.accts {
		a := &m.accts[i]
		sizes[i] = a.n
		total += a.n
		if a.imported > 0 {
			imported++
		}
		if a.t0+int64(a.n)*a.slot > m.now-30*usDay {
			active++
		}
	}
	slices.Sort(sizes)
	at := func(q float64) int { return sizes[int(q*float64(len(sizes)-1))] }
	var top int
	for _, n := range sizes[len(sizes)-len(sizes)/100:] {
		top += n
	}
	log.Printf("%d accounts, %d writes; records: median %d, 90%% %d, 99%% %d, 99.9%% %d, largest %d; the largest 1%% have %.0f%%",
		len(sizes), total, at(.5), at(.9), at(.99), at(.999), sizes[len(sizes)-1], 100*float64(top)/float64(total))
	log.Printf("%d imported, %d wrote in the last 30 days", imported, active)
}

func (m *model) make(base, cocoonState, refState string, workers, cacheMB int) error {
	began := time.Now()
	for from, to := range map[string]string{filepath.Join(base, "cocoon"): cocoonState, filepath.Join(base, "ref"): refState} {
		if _, err := os.Stat(to); err == nil {
			return fmt.Errorf("%s exists", to)
		}
		if err := os.CopyFS(to, os.DirFS(from)); err != nil {
			return err
		}
	}
	sp, err := newSpill(cocoonState+".spill", m.start-usHour, m.now, min(max(m.Accounts/200, 8), 500))
	if err != nil {
		return err
	}
	defer os.RemoveAll(sp.dir)
	outcomes := make([]*outcome, len(m.accts))
	order := make([]int, len(m.accts))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int { return cmp.Compare(m.accts[b].n, m.accts[a].n) })
	var next, commits atomic.Int64
	var wg sync.WaitGroup
	var failed atomic.Pointer[error]
	for range workers {
		wg.Go(func() {
			to := &tee{spill: sp}
			for failed.Load() == nil {
				n := int(next.Add(1)) - 1
				if n >= len(order) {
					return
				}
				a := &m.accts[order[n]]
				to.ref = &refStore{m: m, state: refState, template: filepath.Join(base, "store.sqlite")}
				o, err := m.replayAccount(a, to)
				if err == nil {
					err = to.ref.finish(o, to.last)
				}
				if err != nil {
					err = fmt.Errorf("account %d: %w", a.idx, err)
					failed.CompareAndSwap(nil, &err)
					return
				}
				outcomes[a.idx] = o
				if done := commits.Add(int64(o.commits)); n%max(len(order)/20, 1) == 0 {
					log.Printf("accounts: %d of %d, %d commits, %.0f/s", n, len(order), done, float64(done)/time.Since(began).Seconds())
				}
			}
		})
	}
	wg.Wait()
	if e := failed.Load(); e != nil {
		return *e
	}
	if err := sp.close(); err != nil {
		return err
	}
	log.Printf("the reference's account stores took %s", time.Since(began).Round(time.Second))
	if err := m.refAccounts(refState, outcomes); err != nil {
		return err
	}

	s := &cocoonStore{m: m, outcomes: outcomes, next: m.start / 1e6}
	if s.password, err = password.Hash(accountPassword); err != nil {
		return err
	}
	if s.db, err = openDatabase(filepath.Join(cocoonState, "data", "cocoon.db"), cacheMB<<10); err != nil {
		return err
	}
	if s.seq, err = openDatabase(filepath.Join(refState, "data", "sequencer.sqlite"), 64<<10); err != nil {
		return err
	}
	if err := s.db.exec("DELETE FROM event_log_starts"); err != nil {
		return err
	}
	if err := s.db.exec(insert("event_log_starts", "id", "seq"), int64(1), s.next); err != nil {
		return err
	}
	if err := s.write(sp); err != nil {
		return err
	}
	if err := m.cocoonAccounts(cocoonState, s.db, outcomes); err != nil {
		return err
	}
	if err := cmp.Or(s.db.close(), s.seq.close()); err != nil {
		return err
	}
	records := 0
	for _, o := range outcomes {
		records += o.records
	}
	log.Printf("%d records, %d commits, %d blobs, %d events, in %s", records, commits.Load(), s.blobs, s.events, time.Since(began).Round(time.Second))
	about, err := json.MarshalIndent(map[string]any{"params": m.params, "records": records, "commits": commits.Load(), "blobs": s.blobs, "events": s.events}, "", " ")
	if err != nil {
		return err
	}
	for _, dir := range []string{cocoonState, refState} {
		if err := os.WriteFile(filepath.Join(dir, "scale.json"), append(about, '\n'), 0o644); err != nil {
			return err
		}
	}
	return nil
}
