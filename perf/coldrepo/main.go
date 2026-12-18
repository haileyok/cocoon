// Command coldrepo measures what a write costs that is the first to its
// account's repo since the server started, and the ones after it, by the size
// of the repo. It works on cocoon and on the reference PDS.
//
//	coldrepo seed -pds URL -out seed.json -spec 10:100,300:100,10000:10,200000:3
//	coldrepo run -pds URL -seed seed.json -pid PID -data DIR -records 300 -ops create,create,delete
//	coldrepo check -db cocoon.db
//
// seed fills accounts with that many records each. The records of all accounts
// but the very large ones are written a few at a time and in random order, so
// that an account's rows lie scattered over the database as they would after
// years of use.
//
// run goes through the accounts of one size, one request at a time, and reports
// each operation's latency, the server's CPU time and what it read from the
// disk. With -drop the files in DIR are dropped from the page cache first.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/haileyok/cocoon/perf/internal/pclient"
	"github.com/haileyok/cocoon/perf/internal/records"
)

const password = "perf-password-1"

var tids pclient.TIDs

type account struct {
	DID     string      `json:"did"`
	Handle  string      `json:"handle"`
	Records int         `json:"records"`
	Sample  [][2]string `json:"sample"` // collection and rkey of a few records

	mu    sync.Mutex
	token string
	left  int
	seen  int
	rng   *rand.Rand
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: coldrepo seed|run|check ...")
	}
	switch os.Args[1] {
	case "seed":
		seed(os.Args[2:])
	case "check":
		check(os.Args[2:])
	case "run":
		run(os.Args[2:])
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}
}

func do(ctx context.Context, c *pclient.Client, a *account, nsid string, body map[string]any) error {
	_, err := c.Do(ctx, pclient.Req{NSID: nsid, Token: a.token, Body: body}, nil)
	return err
}

func login(ctx context.Context, c *pclient.Client, a *account) error {
	var out struct {
		AccessJwt string `json:"accessJwt"`
	}
	ip := fmt.Sprintf("198.18.%d.%d", rand.IntN(256), rand.IntN(256))
	_, err := c.Do(ctx, pclient.Req{NSID: "com.atproto.server.createSession", Headers: map[string]string{"X-Forwarded-For": ip},
		Body: map[string]string{"identifier": a.DID, "password": password}}, &out)
	a.token = out.AccessJwt
	return err
}

func parallel(n, conc int, fn func(i int) error) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, conc)
	for i := range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			if err := fn(i); err != nil {
				log.Fatal(err)
			}
		})
	}
	wg.Wait()
}

func seed(args []string) {
	fl := flag.NewFlagSet("seed", flag.ExitOnError)
	pds := fl.String("pds", "http://127.0.0.1:2783", "PDS")
	out := fl.String("out", "seed.json", "file to write")
	spec := fl.String("spec", "10:100,300:100,10000:10,200000:3", "records:accounts, comma separated")
	conc := fl.Int("concurrency", 16, "requests at a time")
	most := fl.Int("batch", 3, "most records in one write, for accounts up to 10,000 records")
	_ = fl.Parse(args)
	ctx := context.Background()
	c := pclient.New(*pds, *conc*2)

	var accounts []*account
	for _, s := range strings.Split(*spec, ",") {
		size, n, _ := strings.Cut(s, ":")
		records, err := strconv.Atoi(size)
		if err != nil {
			log.Fatal(err)
		}
		count, err := strconv.Atoi(n)
		if err != nil {
			log.Fatal(err)
		}
		for range count {
			i := len(accounts)
			accounts = append(accounts, &account{Handle: fmt.Sprintf("c%06d.perf.test", i), Records: records, left: records, rng: rand.New(rand.NewPCG(uint64(i), 99))})
		}
	}
	start := time.Now()
	parallel(len(accounts), *conc, func(i int) error {
		a := accounts[i]
		var got struct {
			AccessJwt string `json:"accessJwt"`
			Did       string `json:"did"`
		}
		ip := fmt.Sprintf("198.18.%d.%d", rand.IntN(256), rand.IntN(256))
		_, err := c.Do(ctx, pclient.Req{NSID: "com.atproto.server.createAccount", Headers: map[string]string{"X-Forwarded-For": ip}, Body: map[string]string{
			"handle": a.Handle, "email": strings.ReplaceAll(a.Handle, ".", "-") + "@perf.test", "password": password,
		}}, &got)
		a.DID, a.token = got.Did, got.AccessJwt
		return err
	})
	log.Printf("%d accounts in %s", len(accounts), time.Since(start).Round(time.Second))

	// One job a write. Which account's is random; an account's own go in order.
	var jobs []*account
	for _, a := range accounts {
		n := (a.Records*2)/(*most+1) + 1
		if a.Records > 10000 {
			n = (a.Records + 199) / 200
		}
		for range n {
			jobs = append(jobs, a)
		}
	}
	rand.New(rand.NewPCG(3, 4)).Shuffle(len(jobs), func(i, j int) { jobs[i], jobs[j] = jobs[j], jobs[i] })
	var written atomic.Int64
	write := func(a *account) error {
		a.mu.Lock()
		defer a.mu.Unlock()
		n := min(200, a.left)
		if a.Records <= 10000 {
			n = min(1+a.rng.IntN(*most), a.left)
		}
		if n == 0 {
			return nil
		}
		var writes []map[string]any
		for range n {
			col, rec := records.Random(a.rng, nil)
			rkey := tids.Next()
			writes = append(writes, map[string]any{"$type": "com.atproto.repo.applyWrites#create", "collection": col, "rkey": rkey, "value": rec})
			// A uniform sample of eight.
			if a.seen++; len(a.Sample) < 8 {
				a.Sample = append(a.Sample, [2]string{col, rkey})
			} else if i := a.rng.IntN(a.seen); i < 8 {
				a.Sample[i] = [2]string{col, rkey}
			}
		}
		a.left -= n
		written.Add(int64(n))
		return do(ctx, c, a, "com.atproto.repo.applyWrites", map[string]any{"repo": a.DID, "writes": writes})
	}
	start = time.Now()
	parallel(len(jobs), *conc, func(i int) error {
		if i%20000 == 0 {
			log.Printf("write %d of %d, %s", i, len(jobs), time.Since(start).Round(time.Second))
		}
		return write(jobs[i])
	})
	parallel(len(accounts), *conc, func(i int) error { // what the random batch sizes left over
		for accounts[i].left > 0 {
			if err := write(accounts[i]); err != nil {
				return err
			}
		}
		return nil
	})
	log.Printf("%d records in %s", written.Load(), time.Since(start).Round(time.Second))
	b, err := json.Marshal(accounts)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		log.Fatal(err)
	}
}

// usage is what the process used up to now.
type usage struct {
	cpu   time.Duration
	disk  int64 // bytes read from the disk
	calls int64 // read system calls
	read  int64 // bytes they read
}

func usageOf(pid int) (u usage) {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/schedstat", pid))
	for _, t := range tasks {
		b, err := os.ReadFile(t)
		if err != nil {
			continue
		}
		f := strings.Fields(string(b))
		ns, _ := strconv.ParseInt(f[0], 10, 64)
		u.cpu += time.Duration(ns)
	}
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/io", pid))
	for _, line := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(line, ": ")
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "read_bytes":
			u.disk = n
		case "syscr":
			u.calls = n
		case "rchar":
			u.read = n
		}
	}
	return u
}

func rss(pid int) int64 {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid))
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.ParseInt(f[1], 10, 64)
	return n * int64(os.Getpagesize())
}

// drop removes the files under dir from the page cache, as far as they are
// written out.
func drop(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		_ = unix.Fdatasync(int(f.Fd()))
		_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
		return nil
	})
}

func run(args []string) {
	fl := flag.NewFlagSet("run", flag.ExitOnError)
	pds := fl.String("pds", "http://127.0.0.1:2783", "PDS")
	seedFile := fl.String("seed", "seed.json", "seed file")
	pid := fl.Int("pid", 0, "the server's process")
	data := fl.String("data", "", "directory of its databases, for -drop")
	dropFirst := fl.Bool("drop", false, "drop the databases from the page cache before the first request")
	size := fl.Int("records", 300, "accounts of this many records")
	limit := fl.Int("n", 0, "at most this many accounts, 0 for all")
	skip := fl.Int("skip", 0, "leave out this many accounts")
	ops := fl.String("ops", "create,create", "what to do to each account, in this order")
	rounds := fl.Bool("rounds", false, "do one operation to all accounts before the next, not all of them to one account")
	conc := fl.Int("concurrency", 1, "accounts at a time; CPU and reads are only in the total line if it isn't 1")
	label := fl.String("label", "", "first column of the output")
	pause := fl.Duration("pause", 3*time.Millisecond, "wait between two requests, so that work after an answer counts for the request before")
	_ = fl.Parse(args)
	ctx := context.Background()
	c := pclient.New(*pds, 64)
	b, err := os.ReadFile(*seedFile)
	if err != nil {
		log.Fatal(err)
	}
	var all, accounts []*account
	if err := json.Unmarshal(b, &all); err != nil {
		log.Fatal(err)
	}
	for _, a := range all {
		if a.Records == *size {
			accounts = append(accounts, a)
		}
	}
	accounts = accounts[min(*skip, len(accounts)):]
	if *limit > 0 {
		accounts = accounts[:min(*limit, len(accounts))]
	}
	if len(accounts) == 0 {
		log.Fatalf("no accounts with %d records", *size)
	}
	rand.New(rand.NewPCG(5, 6)).Shuffle(len(accounts), func(i, j int) { accounts[i], accounts[j] = accounts[j], accounts[i] })
	parallel(len(accounts), 12, func(i int) error { return login(ctx, c, accounts[i]) })
	time.Sleep(500 * time.Millisecond)
	if *dropFirst {
		drop(*data)
	}
	steps := strings.Split(*ops, ",")
	type cost struct {
		wall time.Duration
		usage
	}
	costs := make([][]cost, len(steps))
	var mu sync.Mutex
	one := func(a *account, step int) error {
		if a.rng == nil {
			a.rng = rand.New(rand.NewPCG(uint64(step), rand.Uint64()))
		}
		body := map[string]any{"repo": a.DID}
		nsid := "com.atproto.repo." + steps[step] + "Record"
		switch steps[step] {
		case "create":
			col, rec := records.Random(a.rng, nil)
			body["collection"], body["record"] = col, rec
		case "put":
			s := a.Sample[0]
			a.Sample = a.Sample[1:]
			body["collection"], body["rkey"], body["record"] = s[0], s[1], records.ForCollection(a.rng, s[0])
		case "delete":
			s := a.Sample[0]
			a.Sample = a.Sample[1:]
			body["collection"], body["rkey"] = s[0], s[1]
		}
		before := usageOf(*pid)
		t := time.Now()
		if err := do(ctx, c, a, nsid, body); err != nil {
			return fmt.Errorf("%s %s: %w", nsid, a.Handle, err)
		}
		wall := time.Since(t)
		if *conc == 1 {
			time.Sleep(*pause)
		}
		after := usageOf(*pid)
		mu.Lock()
		defer mu.Unlock()
		costs[step] = append(costs[step], cost{wall, usage{after.cpu - before.cpu, after.disk - before.disk, after.calls - before.calls, after.read - before.read}})
		return nil
	}
	start, before, rssBefore := time.Now(), usageOf(*pid), rss(*pid)
	if *rounds {
		for step := range steps {
			parallel(len(accounts), *conc, func(i int) error { return one(accounts[i], step) })
		}
	} else {
		parallel(len(accounts), *conc, func(i int) error {
			for step := range steps {
				if err := one(accounts[i], step); err != nil {
					return err
				}
			}
			return nil
		})
	}
	for step, cs := range costs {
		slices.SortFunc(cs, func(a, b cost) int { return int(a.wall - b.wall) })
		var sum usage
		for _, c := range cs {
			sum.cpu += c.cpu
			sum.disk += c.disk
			sum.calls += c.calls
			sum.read += c.read
		}
		n := len(cs)
		fmt.Printf("%s\t%d\t%d:%s\tn=%d\tp50 %.2f ms\tp90 %.2f\tmax %.2f", *label, *size, step+1, steps[step], n,
			ms(cs[n/2].wall), ms(cs[n*9/10].wall), ms(cs[n-1].wall))
		// With several at a time, what one request used includes the others'.
		if *conc == 1 {
			fmt.Printf("\tcpu %.2f ms\tdisk %.0f KB\treads %d, %.0f KB", ms(sum.cpu)/float64(n), float64(sum.disk)/float64(n)/1024, sum.calls/int64(n), float64(sum.read)/float64(n)/1024)
		}
		fmt.Println()
	}
	after := usageOf(*pid)
	fmt.Printf("%s\t%d\ttotal\t%d requests in %s, %.2f ms CPU each, RSS %d to %d MB\n", *label, *size, len(accounts)*len(steps), time.Since(start).Round(time.Millisecond),
		ms(after.cpu-before.cpu)/float64(len(accounts)*len(steps)), rssBefore>>20, rss(*pid)>>20)
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
