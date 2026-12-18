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
	"math/rand/v2"
	"os"
	"os/signal"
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
	signOnce    bool
}

func main() {
	var cfg config
	flag.StringVar(&cfg.pds, "pds", "http://127.0.0.1:2583", "PDS base URL")
	flag.StringVar(&cfg.plc, "plc", "http://127.0.0.1:2582", "stub PLC base URL (for KEM keys)")
	flag.StringVar(&cfg.seedPath, "seed", defaultSeedPath(), "seed file written by perf/seed")
	flag.StringVar(&cfg.workload, "workload", "mixed", "writes | sync-reads | firehose | spaces | mixed")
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
	flag.BoolVar(&cfg.signOnce, "sign-once", false, "spaces/mixed: sign once per credential and repo and send that with each request, as the reference's client does, instead of signing each request")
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
	lg := &loadgen{cfg: cfg, seed: seed, c: pclient.New(cfg.pds, conns), stats: newStats()}
	if err := lg.setup(ctx); err != nil {
		log.Fatalf("setup: %v", err)
	}
	log.Printf("workload=%s duration=%s concurrency=%d", cfg.workload, cfg.duration, cfg.concurrency)

	runCtx, cancel := context.WithTimeout(ctx, cfg.duration)
	defer cancel()
	start := time.Now()
	go lg.progress(runCtx, start)
	switch cfg.workload {
	case "writes":
		lg.runWorkers(runCtx, lg.writeOp)
	case "sync-reads":
		lg.runWorkers(runCtx, lg.readOp)
	case "spaces":
		lg.runWorkers(runCtx, lg.spaceOp)
	case "firehose":
		lg.runFirehose(runCtx)
	case "mixed":
		lg.runMixed(runCtx)
	default:
		log.Fatalf("unknown workload %q", cfg.workload)
	}
	elapsed := time.Since(start)
	sum := lg.stats.summary(cfg, elapsed)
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

	normal, big []*pclient.Account
	byDID       map[string]*pclient.Account

	// writes: records this run created, per account, for updates/deletes.
	createdMu sync.Mutex
	created   map[string][]string // did -> "collection/rkey"
	tids      pclient.TIDs

	// sync-reads: known records.
	known []knownRecord

	// spaces
	spaceState *spaceState

	// firehose
	fh *firehoseStats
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
	w := lg.cfg.workload
	needLogin := w == "writes" || w == "spaces" || w == "mixed" || w == "firehose"
	if needLogin {
		t := time.Now()
		if err := forEach(ctx, lg.seed.Accounts, 16, func(a *pclient.Account) error { return lg.c.Login(ctx, a) }); err != nil {
			return err
		}
		log.Printf("logged in %d accounts in %s", len(lg.seed.Accounts), time.Since(t).Round(time.Millisecond))
	}
	if w == "sync-reads" || w == "mixed" {
		if err := lg.setupReads(ctx); err != nil {
			return err
		}
	}
	if w == "spaces" || w == "mixed" {
		if err := lg.setupSpaces(ctx); err != nil {
			return err
		}
	}
	return nil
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
func (lg *loadgen) runWorkers(ctx context.Context, op func(ctx context.Context, r *rand.Rand)) {
	var wg sync.WaitGroup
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
	lg.fh = newFirehoseStats()
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Go(func() { lg.consume(ctx, i, false) })
	}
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
	wg.Wait()
}

// timed runs fn and records it under name. Context cancellation at the end
// of the run is not counted as an error.
func (lg *loadgen) timed(ctx context.Context, name string, fn func() (int64, error)) error {
	t := time.Now()
	n, err := fn()
	d := time.Since(t)
	if err != nil && ctx.Err() != nil {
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
}

type stats struct {
	mu  sync.Mutex
	ops map[string]*opStats
	ok  atomic.Int64
	bad atomic.Int64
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

func (s *stats) totals() (int64, int64) { return s.ok.Load(), s.bad.Load() }

type opSummary struct {
	Op        string         `json:"op"`
	Count     int            `json:"count"`
	PerSec    float64        `json:"perSec"`
	P50ms     float64        `json:"p50ms"`
	P90ms     float64        `json:"p90ms"`
	P99ms     float64        `json:"p99ms"`
	MaxMs     float64        `json:"maxMs"`
	MBPerSec  float64        `json:"mbPerSec"`
	Errors    int            `json:"errors"`
	ErrorMsgs map[string]int `json:"errorMsgs,omitempty"`
}

type summary struct {
	Workload    string         `json:"workload"`
	Duration    string         `json:"duration"`
	Concurrency int            `json:"concurrency"`
	TotalOK     int64          `json:"totalOk"`
	TotalErrors int64          `json:"totalErrors"`
	OKPerSec    float64        `json:"okPerSec"`
	Ops         []opSummary    `json:"ops"`
	Extra       map[string]any `json:"extra,omitempty"`
}

func pct(xs []time.Duration, p float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	i := int(float64(len(xs)-1) * p)
	return float64(xs[i].Microseconds()) / 1000
}

func (s *stats) summary(cfg config, elapsed time.Duration) *summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	sum := &summary{Workload: cfg.workload, Duration: elapsed.Round(time.Millisecond).String(), Concurrency: cfg.concurrency, Extra: map[string]any{}}
	for name, o := range s.ops {
		sort.Slice(o.lat, func(i, j int) bool { return o.lat[i] < o.lat[j] })
		os := opSummary{
			Op: name, Count: len(o.lat), PerSec: float64(len(o.lat)) / elapsed.Seconds(),
			P50ms: pct(o.lat, 0.5), P90ms: pct(o.lat, 0.9), P99ms: pct(o.lat, 0.99), MaxMs: pct(o.lat, 1),
			MBPerSec: float64(o.bytes) / elapsed.Seconds() / 1e6, Errors: o.errs,
		}
		if o.errs > 0 {
			os.ErrorMsgs = o.errMsg
		}
		sum.Ops = append(sum.Ops, os)
		sum.TotalOK += int64(len(o.lat))
		sum.TotalErrors += int64(o.errs)
	}
	sort.Slice(sum.Ops, func(i, j int) bool { return sum.Ops[i].Count > sum.Ops[j].Count })
	sum.OKPerSec = float64(sum.TotalOK) / elapsed.Seconds()
	return sum
}

func (s *summary) print() {
	fmt.Printf("\n== %s: %s, concurrency %d: %d ok (%.1f/s), %d errors\n", s.Workload, s.Duration, s.Concurrency, s.TotalOK, s.OKPerSec, s.TotalErrors)
	fmt.Printf("%-34s %9s %9s %9s %9s %9s %9s %8s %7s\n", "op", "count", "per_sec", "p50_ms", "p90_ms", "p99_ms", "max_ms", "MB/s", "errors")
	for _, o := range s.Ops {
		fmt.Printf("%-34s %9d %9.1f %9.2f %9.2f %9.2f %9.1f %8.2f %7d\n", o.Op, o.Count, o.PerSec, o.P50ms, o.P90ms, o.P99ms, o.MaxMs, o.MBPerSec, o.Errors)
	}
	for _, o := range s.Ops {
		for m, n := range o.ErrorMsgs {
			fmt.Printf("  error %s x%d: %s\n", o.Op, n, strings.ReplaceAll(m, "\n", " "))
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
