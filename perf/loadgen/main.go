// Command loadgen drives a local perf cocoon with one of several workloads
// and reports throughput and latency per operation. See perf/README.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"math/rand/v2"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
)

type config struct {
	pds, plc    string
	seedPath    string
	workload    string
	duration    time.Duration
	concurrency int
	outPath     string
	consumers   int
	replayFrac  float64
	writers     int
	writeRate   float64
	hotFrac     float64
	bigFrac     float64
	verify      bool
	warmup      time.Duration
	rate        float64
	n           int
	from        int
	keys        string
	skew        float64
	gzip        bool
	serverPID   int
	metrics     string
	wal         string
	window      string
	keep        string
	exports     int
	signOnce    bool
}

func main() {
	var cfg config
	flag.StringVar(&cfg.pds, "pds", "http://127.0.0.1:2583", "PDS base URL")
	flag.StringVar(&cfg.plc, "plc", "http://127.0.0.1:2582", "stub PLC base URL (for KEM keys)")
	flag.StringVar(&cfg.seedPath, "seed", defaultSeedPath(), "seed file written by perf/seed")
	flag.StringVar(&cfg.workload, "workload", "mixed", "writes | creates | sync-reads | firehose | spaces | mixed | prod | op:NAME (see ops.go) | pt:NAME (see passthrough.go)")
	flag.DurationVar(&cfg.duration, "duration", 90*time.Second, "how long to run (keep it longer than the microscope recording)")
	flag.IntVar(&cfg.concurrency, "concurrency", 32, "request workers")
	flag.StringVar(&cfg.outPath, "out", "", "JSON summary path (default /tmp/cocoon-perf/results/<workload>-<time>.json)")
	flag.IntVar(&cfg.consumers, "consumers", 32, "firehose: subscribeRepos consumers")
	flag.Float64Var(&cfg.replayFrac, "replay-frac", 0.5, "firehose: fraction of consumers replaying from the oldest retained event")
	flag.IntVar(&cfg.writers, "writers", 8, "firehose: writer goroutines producing commits")
	flag.Float64Var(&cfg.writeRate, "write-rate", 0, "firehose: total commits/s cap for the writers (0 = unthrottled)")
	flag.Float64Var(&cfg.hotFrac, "hot-frac", 0.1, "writes: fraction of writes aimed at a few hot repos (concurrent same-repo writes)")
	flag.Float64Var(&cfg.bigFrac, "big-frac", 0.02, "writes/sync-reads: fraction of operations on the very large repos")
	flag.BoolVar(&cfg.verify, "verify", false, "firehose: consumers verify commits (signatures via the stub PLC, MST inversion), as a relay would")
	flag.DurationVar(&cfg.warmup, "warmup", 0, "run the workload this long before measuring")
	flag.BoolVar(&cfg.gzip, "gzip", false, "ask for compressed answers to the read operations, as browsers and most relays do")
	flag.Float64Var(&cfg.skew, "skew", 1, "raise the accounts' weights in the seed file to this power (0 = all equally likely)")
	flag.IntVar(&cfg.n, "n", 0, "cold-creates, cold-lists, cold-exports, cold-gets: end after this many accounts or records (0 = all); same-creates: after this many creates")
	flag.IntVar(&cfg.from, "from", 0, "same-creates: leave out this many creates at the start of the list, those that another run has sent")
	flag.StringVar(&cfg.keys, "keys", "", "cold-gets, cold-lists: a file with the records to read, or the collections to list, one a line: DID, collection, rkey")
	flag.Float64Var(&cfg.rate, "rate", 0, "start this many operations a second at random (Poisson) times, however slow the server is, instead of keeping -concurrency workers busy")
	flag.IntVar(&cfg.serverPID, "server-pid", 0, "also report what this process used: CPU, disk writes, allocations, GC and peak RSS")
	flag.StringVar(&cfg.metrics, "metrics", "http://127.0.0.1:2584", "server metrics listener, for -server-pid")
	flag.StringVar(&cfg.wal, "wal", "", "SQLite WAL to report the peak size of, for -server-pid")
	flag.StringVar(&cfg.window, "window", "", "when the measured time starts, write \"SERVER-PID SECONDS OUT\" to this file, for instructions.sh")
	flag.BoolVar(&cfg.signOnce, "sign-once", false, "spaces/mixed: sign once per credential and repo and send that with each request, as the reference's client does, instead of signing each request")
	flag.StringVar(&cfg.keep, "keep", "", "pt:refresh, pt:oauth: take the sessions that the run before left in this file, and leave them there again, for several runs on one server")
	flag.IntVar(&cfg.exports, "beside-exports", 0, "this many more clients export the largest repos over and over; they count as beside.getRepo, not among the requests")
	flag.Parse()

	seed, err := pclient.LoadSeed(cfg.seedPath)
	if err != nil {
		log.Fatalf("load seed: %v (run perf/seed first)", err)
	}
	if cfg.outPath == "" {
		_ = os.MkdirAll("/tmp/cocoon-perf/results", 0o755)
		cfg.outPath = fmt.Sprintf("/tmp/cocoon-perf/results/%s-%s.json", cfg.workload, time.Now().Format("20060102-150405"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	conns := cfg.concurrency + cfg.writers + 8
	lg := &loadgen{cfg: cfg, seed: seed, c: pclient.New(cfg.pds, conns), stats: newStats(), measuring: make(chan struct{})}
	if err := lg.setup(ctx); err != nil {
		log.Fatalf("setup: %v", err)
	}
	log.Printf("workload=%s duration=%s concurrency=%d", cfg.workload, cfg.duration, cfg.concurrency)

	run := lg.workload(cfg.workload)
	if run == nil {
		log.Fatalf("unknown workload %q", cfg.workload)
	}
	runCtx, cancel := context.WithTimeout(ctx, cfg.warmup+cfg.duration)
	defer cancel()
	done := make(chan struct{})
	go func() {
		var beside sync.WaitGroup
		for i := range cfg.exports {
			beside.Go(func() { lg.keepExporting(runCtx, i) })
		}
		run(runCtx)
		cancel() // a run that ends by itself
		beside.Wait()
		close(done)
	}()
	// The measured window starts after the warmup, on the same workers and
	// connections.
	select {
	case <-time.After(cfg.warmup):
	case <-done:
	}
	lg.stats.reset()
	if lg.fh != nil && cfg.warmup > 0 {
		lg.fh.resetWindow()
	}
	if lg.fan != nil {
		lg.fan.resetWindow()
	}
	start := time.Now()
	watch := startServerWatch(cfg.serverPID, cfg.metrics, cfg.wal)
	if cfg.window != "" {
		line := fmt.Sprintf("%d %.1f %s\n", cfg.serverPID, cfg.duration.Seconds(), cfg.outPath)
		if err := os.WriteFile(cfg.window+".new", []byte(line), 0o644); err == nil {
			_ = os.Rename(cfg.window+".new", cfg.window)
		}
	}
	close(lg.measuring)
	go lg.progress(runCtx, start)
	go lg.stats.markMinutes(runCtx, cfg.serverPID)
	<-runCtx.Done()
	elapsed := time.Since(start)
	ok, _ := lg.stats.totals()
	var used map[string]float64
	if watch != nil {
		used = watch.stop(ok)
	}
	<-done
	if err := lg.writeKept(); err != nil {
		log.Fatalf("keep: %v", err)
	}
	sum := lg.stats.summary(cfg, elapsed)
	sum.Server = used
	lg.extra(sum)
	sum.print()
	b, _ := json.MarshalIndent(sum, "", " ")
	if err := os.WriteFile(cfg.outPath, b, 0o644); err != nil {
		log.Printf("write summary: %v", err)
	} else {
		log.Printf("summary written to %s", cfg.outPath)
	}
}

type loadgen struct {
	cfg   config
	seed  *pclient.Seed
	c     *pclient.Client
	stats *stats
	// measuring is closed when the warmup is over.
	measuring chan struct{}

	normal, big []*pclient.Account
	any         *picker // of normal
	byDID       map[string]*pclient.Account

	// writes: records this run created, per account, for updates/deletes.
	createdMu sync.Mutex
	created   map[string][]string // did -> "collection/rkey"
	tids      pclient.TIDs

	// sync-reads: known records.
	known   []knownRecord
	keys    []knownRecord // cold-gets: what to read
	sampled bool          // choose from the accounts' Sample instead

	// spaces
	spaceState *spaceState

	// firehose
	fh   *firehoseStats
	fan  *fanout
	back *comeback
}

type knownRecord struct {
	did, collection, rkey, cid string
}

func (lg *loadgen) setup(ctx context.Context) error {
	lg.byDID = map[string]*pclient.Account{}
	lg.created = map[string][]string{}
	for _, a := range lg.seed.Accounts {
		lg.byDID[a.DID] = a
		if a.Kind == "big" {
			lg.big = append(lg.big, a)
		} else {
			lg.normal = append(lg.normal, a)
		}
	}
	if len(lg.normal) == 0 {
		return errors.New("seed has no accounts")
	}
	lg.any = newPicker(lg.normal, lg.cfg.skew)
	w := lg.cfg.workload
	mix := w == "mixed" || w == "prod" || strings.HasPrefix(w, "op:")
	needLogin := w != "sync-reads"
	if needLogin {
		t := time.Now()
		signIn := lg.seed.Accounts
		if strings.HasPrefix(w, "pt:") {
			lg.normal = someAccounts(lg.normal)
			lg.any = newPicker(lg.normal, lg.cfg.skew)
			signIn = lg.normal
		}
		if err := forEach(ctx, signIn, 16, func(a *pclient.Account) error {
			if a.AccessJwt != "" {
				a.Token = a.AccessJwt
				return nil
			}
			return lg.c.Login(ctx, a)
		}); err != nil {
			return err
		}
		log.Printf("logged in %d accounts in %s", len(signIn), time.Since(t).Round(time.Millisecond))
	}
	if w == "cold-gets" || w == "cold-lists" && lg.cfg.keys != "" {
		var err error
		if lg.keys, err = loadKeys(lg.cfg.keys, lg.cfg.n); err != nil {
			return err
		}
	}
	if w == "sync-reads" || mix {
		if err := lg.setupReads(ctx); err != nil {
			return err
		}
	}
	if w == "spaces" || w == "mixed" || w == "prod" || strings.HasPrefix(w, "op:space.") {
		if err := lg.setupSpaces(ctx); err != nil {
			return err
		}
	}
	return lg.passthroughSetup(ctx, w)
}

func forEach[T any](ctx context.Context, xs []T, conc int, fn func(T) error) error {
	var wg sync.WaitGroup
	sem := make(chan struct{}, conc)
	var mu sync.Mutex
	var first error
	for _, x := range xs {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			if err := fn(x); err != nil {
				mu.Lock()
				if first == nil {
					first = err
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return first
}

// runWorkers runs op in a loop on cfg.concurrency workers until ctx ends.
// With cfg.rate set it starts operations at that rate instead, each on its own
// goroutine, so a slow response does not hold back the next request and the
// latencies include what a client would have waited.
func (lg *loadgen) runWorkers(ctx context.Context, op func(ctx context.Context, r *rand.Rand)) {
	var wg sync.WaitGroup
	if lg.cfg.rate > 0 {
		r := rand.New(rand.NewPCG(1, uint64(time.Now().UnixNano())))
		next := time.Now()
		for ctx.Err() == nil {
			next = next.Add(time.Duration(r.ExpFloat64() / lg.cfg.rate * float64(time.Second)))
			time.Sleep(time.Until(next))
			or := rand.New(rand.NewPCG(r.Uint64(), r.Uint64()))
			wg.Go(func() { op(ctx, or) })
		}
		wg.Wait()
		return
	}
	for i := range lg.cfg.concurrency {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(uint64(i), uint64(time.Now().UnixNano())))
			for ctx.Err() == nil {
				op(ctx, r)
			}
		})
	}
	wg.Wait()
}

func (lg *loadgen) runMixed(ctx context.Context) {
	// Two live firehose consumers ride along, as relays would.
	lg.withConsumers(ctx, 2, func() {
		lg.runWorkers(ctx, func(ctx context.Context, r *rand.Rand) {
			switch n := r.IntN(100); {
			case n < 30:
				lg.writeOp(ctx, r)
			case n < 70:
				lg.readOp(ctx, r)
			default:
				lg.spaceOp(ctx, r)
			}
		})
	})
}

// withConsumers runs fn with n live firehose consumers connected.
func (lg *loadgen) withConsumers(ctx context.Context, n int, fn func()) {
	lg.fh = newFirehoseStats()
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { lg.consume(ctx, i, false) })
	}
	fn()
	wg.Wait()
}

// timed runs fn and records it under name. A request cut off by the end of the
// run is not an error, but how long it had waited is kept: if the server stands
// still, those are the only requests that show it.
func (lg *loadgen) timed(ctx context.Context, name string, fn func() (int64, error)) error {
	t := time.Now()
	n, err := fn()
	d := time.Since(t)
	if err != nil && ctx.Err() != nil {
		lg.stats.cutOff(d)
		return err
	}
	lg.stats.record(name, d, n, err)
	return err
}

func (lg *loadgen) progress(ctx context.Context, start time.Time) {
	tk := time.NewTicker(10 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			ok, errs := lg.stats.totals()
			extra := ""
			if lg.fh != nil {
				extra = fmt.Sprintf(" firehose_events=%d", lg.fh.events.Load())
			}
			log.Printf("... %s: %d ok (%.0f/s), %d errors%s", time.Since(start).Round(time.Second), ok, float64(ok)/time.Since(start).Seconds(), errs, extra)
		}
	}
}

// --- stats ---

type opStats struct {
	lat    []time.Duration
	bytes  int64
	errs   int
	errMsg map[string]int
	part   bool // not an operation of its own, so not in the totals
}

type stats struct {
	mu  sync.Mutex
	ops map[string]*opStats
	// Requests still unanswered at the end, and the longest wait among them.
	cut    int
	cutMax time.Duration
	ok     atomic.Int64
	bad    atomic.Int64
	// minutes are marks for the results of each minute of a long run.
	minutes []minuteMark
}

type minuteMark struct {
	lat, errs map[string]int // by operation: how many there were
	rssMB     float64
}

// markMinutes marks the end of every minute until ctx is done. A run of less than two
// has no use for it.
func (s *stats) markMinutes(ctx context.Context, pid int) {
	tk := time.NewTicker(time.Minute)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
		m := minuteMark{lat: map[string]int{}, errs: map[string]int{}}
		if pid > 0 {
			m.rssMB = procStatus(pid)["rssMB"]
		}
		s.mu.Lock()
		for name, o := range s.ops {
			m.lat[name], m.errs[name] = len(o.lat), o.errs
		}
		s.minutes = append(s.minutes, m)
		s.mu.Unlock()
	}
}

type minuteSummary struct {
	OK     int     `json:"ok"`
	Errors int     `json:"errors"`
	P99ms  float64 `json:"p99ms"`
	RSSMB  float64 `json:"rssMB,omitempty"`
}

// byMinute returns what operation o did in each full minute. o.lat must still be in the
// order in which it was recorded.
func (s *stats) byMinute(name string, o *opStats) []minuteSummary {
	if len(s.minutes) < 2 {
		return nil
	}
	var out []minuteSummary
	lat, errs := 0, 0
	for _, m := range s.minutes {
		part := slices.Sorted(slices.Values(o.lat[lat:m.lat[name]]))
		out = append(out, minuteSummary{OK: len(part), Errors: m.errs[name] - errs, P99ms: pct(part, 0.99), RSSMB: m.rssMB})
		lat, errs = m.lat[name], m.errs[name]
	}
	return out
}

func newStats() *stats { return &stats{ops: map[string]*opStats{}} }

func (s *stats) record(name string, d time.Duration, n int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.ops[name]
	if o == nil {
		o = &opStats{errMsg: map[string]int{}}
		s.ops[name] = o
	}
	if err != nil {
		o.errs++
		msg := err.Error()
		if len(msg) > 160 {
			msg = msg[:160]
		}
		if len(o.errMsg) < 20 || o.errMsg[msg] > 0 {
			o.errMsg[msg]++
		}
		s.bad.Add(1)
		return
	}
	o.lat = append(o.lat, d)
	o.bytes += n
	s.ok.Add(1)
}

// recordPart records a latency inside an operation that is already counted.
func (s *stats) recordPart(name string, d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.ops[name]
	if o == nil {
		o = &opStats{errMsg: map[string]int{}, part: true}
		s.ops[name] = o
	}
	o.lat = append(o.lat, d)
}

// reset forgets everything recorded so far, when the warmup ends.
func (s *stats) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ops = map[string]*opStats{}
	s.ok.Store(0)
	s.bad.Store(0)
}

func (s *stats) totals() (int64, int64) { return s.ok.Load(), s.bad.Load() }

type opSummary struct {
	Op        string          `json:"op"`
	Count     int             `json:"count"`
	PerSec    float64         `json:"perSec"`
	P50ms     float64         `json:"p50ms"`
	P90ms     float64         `json:"p90ms"`
	P99ms     float64         `json:"p99ms"`
	MaxMs     float64         `json:"maxMs"`
	MeanMs    float64         `json:"meanMs"`
	MBPerSec  float64         `json:"mbPerSec"`
	Errors    int             `json:"errors"`
	ErrorMsgs map[string]int  `json:"errorMsgs,omitempty"`
	Minutes   []minuteSummary `json:"minutes,omitempty"`
}

type summary struct {
	Workload    string      `json:"workload"`
	Duration    string      `json:"duration"`
	Concurrency int         `json:"concurrency"`
	TotalOK     int64       `json:"totalOk"`
	TotalErrors int64       `json:"totalErrors"`
	OKPerSec    float64     `json:"okPerSec"`
	All         opSummary   `json:"all"` // of every operation
	Ops         []opSummary `json:"ops"`
	// CutOff requests had no answer when the run ended; the longest had waited
	// CutOffMaxMs. They are in no percentile.
	CutOff      int     `json:"cutOff"`
	CutOffMaxMs float64 `json:"cutOffMaxMs"`
	// Server is what the server process used, with -server-pid.
	Server map[string]float64 `json:"server,omitempty"`
	Extra  map[string]any     `json:"extra,omitempty"`
}

func pct(xs []time.Duration, p float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	i := int(float64(len(xs)-1) * p)
	return float64(xs[i].Microseconds()) / 1000
}

func (s *stats) cutOff(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cut++
	s.cutMax = max(s.cutMax, d)
}

func (s *stats) summary(cfg config, elapsed time.Duration) *summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	sum := &summary{Workload: cfg.workload, Duration: elapsed.Round(time.Millisecond).String(), Concurrency: cfg.concurrency, Extra: map[string]any{},
		CutOff: s.cut, CutOffMaxMs: float64(s.cutMax) / float64(time.Millisecond)}
	var all []time.Duration
	for name, o := range s.ops {
		minutes := s.byMinute(name, o)
		sort.Slice(o.lat, func(i, j int) bool { return o.lat[i] < o.lat[j] })
		var total time.Duration
		for _, d := range o.lat {
			total += d
		}
		os := opSummary{
			Minutes: minutes,
			Op:      name, Count: len(o.lat), PerSec: float64(len(o.lat)) / elapsed.Seconds(),
			P50ms: pct(o.lat, 0.5), P90ms: pct(o.lat, 0.9), P99ms: pct(o.lat, 0.99), MaxMs: pct(o.lat, 1),
			MeanMs: float64(total.Microseconds()) / 1000 / float64(max(1, len(o.lat))), MBPerSec: float64(o.bytes) / elapsed.Seconds() / 1e6, Errors: o.errs,
		}
		if o.errs > 0 {
			os.ErrorMsgs = o.errMsg
		}
		sum.Ops = append(sum.Ops, os)
		if !o.part {
			sum.TotalOK += int64(len(o.lat))
			all = append(all, o.lat...)
			sum.All.MBPerSec += os.MBPerSec
		}
		sum.TotalErrors += int64(o.errs)
	}
	sort.Slice(sum.Ops, func(i, j int) bool { return sum.Ops[i].Count > sum.Ops[j].Count })
	sum.OKPerSec = float64(sum.TotalOK) / elapsed.Seconds()
	slices.Sort(all)
	sum.All.Count, sum.All.PerSec, sum.All.Errors = len(all), sum.OKPerSec, int(sum.TotalErrors)
	sum.All.P50ms, sum.All.P90ms, sum.All.P99ms, sum.All.MaxMs = pct(all, 0.5), pct(all, 0.9), pct(all, 0.99), pct(all, 1)
	return sum
}

func (s *summary) print() {
	fmt.Printf("\n== %s: %s, concurrency %d: %d ok (%.1f/s), %d errors\n", s.Workload, s.Duration, s.Concurrency, s.TotalOK, s.OKPerSec, s.TotalErrors)
	fmt.Printf("%d requests were cut off at the end, the longest after %.1f ms\n", s.CutOff, s.CutOffMaxMs)
	fmt.Printf("%-34s %9s %9s %9s %9s %9s %9s %8s %7s\n", "op", "count", "per_sec", "p50_ms", "p90_ms", "p99_ms", "max_ms", "MB/s", "errors")
	for _, o := range s.Ops {
		fmt.Printf("%-34s %9d %9.1f %9.2f %9.2f %9.2f %9.1f %8.2f %7d\n", o.Op, o.Count, o.PerSec, o.P50ms, o.P90ms, o.P99ms, o.MaxMs, o.MBPerSec, o.Errors)
	}
	for _, o := range s.Ops {
		for m, n := range o.ErrorMsgs {
			fmt.Printf("  error %s x%d: %s\n", o.Op, n, strings.ReplaceAll(m, "\n", " "))
		}
	}
	if len(s.Server) > 0 {
		keys := slices.Sorted(maps.Keys(s.Server))
		for _, k := range keys {
			fmt.Printf("server.%s: %.3f\n", k, s.Server[k])
		}
	}
	if len(s.Extra) > 0 {
		keys := make([]string, 0, len(s.Extra))
		for k := range s.Extra {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("%s: %v\n", k, s.Extra[k])
		}
	}
}

func (lg *loadgen) extra(sum *summary) {
	if lg.fh != nil {
		lg.fh.report(sum, lg.cfg)
	}
	if lg.fan != nil {
		lg.fan.report(sum, lg.cfg)
	}
	if lg.back != nil {
		lg.back.report(sum)
	}
	if n := len(idle.conns); n > 0 {
		sum.Extra["idleConns.open"] = int64(n) - idle.closed.Load()
	}
}

// defaultSeedPath is $PERF_DIR/state/seed.json (PERF_DIR defaults to
// /tmp/cocoon-perf, as in run-cocoon.sh).
func defaultSeedPath() string {
	dir := os.Getenv("PERF_DIR")
	if dir == "" {
		dir = "/tmp/cocoon-perf"
	}
	return dir + "/state/seed.json"
}
