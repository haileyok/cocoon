package main

import (
	"context"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jcalabro/atmos/identity"
	"github.com/jcalabro/atmos/streaming"
	atsync "github.com/jcalabro/atmos/sync"
	"github.com/jcalabro/gt"
)

type firehoseStats struct {
	events  atomic.Int64
	commits atomic.Int64
	errs    atomic.Int64
	gaps    atomic.Int64

	mu sync.Mutex
	// lag of live consumers: receive time minus the commit's time field.
	liveLag []time.Duration
	// first seq any live consumer saw, and when each replaying consumer
	// first reached it.
	liveStart  int64
	caughtUp   []time.Duration
	notCaught  int
	perConsume []int64
	errMsgs    map[string]int
	started    time.Time
}

func newFirehoseStats() *firehoseStats {
	return &firehoseStats{errMsgs: map[string]int{}, started: time.Now()}
}

// resetWindow drops the live-delivery figures gathered during the warmup.
func (fh *firehoseStats) resetWindow() {
	fh.mu.Lock()
	defer fh.mu.Unlock()
	fh.events.Store(0)
	fh.commits.Store(0)
	fh.liveLag = nil
	fh.started = time.Now()
}

func (lg *loadgen) runFirehose(ctx context.Context) {
	lg.fh = newFirehoseStats()
	var wg sync.WaitGroup
	replay := int(float64(lg.cfg.consumers) * lg.cfg.replayFrac)
	// Live consumers first, so the replaying ones have a head to reach.
	for i := range lg.cfg.consumers - replay {
		wg.Go(func() { lg.consume(ctx, i, false) })
	}
	time.Sleep(200 * time.Millisecond)
	for i := range replay {
		wg.Go(func() { lg.consume(ctx, 1000+i, true) })
	}

	var tick <-chan time.Time
	if lg.cfg.writeRate > 0 {
		t := time.NewTicker(time.Duration(float64(time.Second) / lg.cfg.writeRate))
		defer t.Stop()
		tick = t.C
	}
	for i := range lg.cfg.writers {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(uint64(i), uint64(time.Now().UnixNano())))
			for ctx.Err() == nil {
				if tick != nil {
					select {
					case <-ctx.Done():
						return
					case <-tick:
					}
				}
				lg.createRecord(ctx, r, lg.normal[r.IntN(len(lg.normal))])
			}
		})
	}
	wg.Wait()
}

// consume reads subscribeRepos until ctx ends. A replaying consumer starts at
// cursor 1, so it replays every retained event.
func (lg *loadgen) consume(ctx context.Context, id int, fromStart bool) {
	fh := lg.fh
	url := strings.Replace(lg.cfg.pds, "http", "ws", 1) + "/xrpc/com.atproto.sync.subscribeRepos"
	opts := streaming.Options{URL: url, BatchSize: gt.Some(1), BatchTimeout: gt.Some(time.Millisecond)}
	// Never let the client resolve DIDs against the real PLC directory: either
	// verify against the stub PLC, or don't verify.
	if lg.cfg.verify {
		v, err := atsync.NewVerifier(atsync.VerifierOptions{
			Directory:  &identity.Directory{Resolver: &identity.DefaultResolver{PLCURL: gt.Some(lg.cfg.plc)}, SkipHandleVerification: true},
			StateStore: atsync.NewMemStateStore(),
			Policy:     gt.Some(atsync.PolicyError),
		})
		if err != nil {
			fh.err(err)
			return
		}
		defer v.Close()
		opts.Verifier = gt.Some(v)
	} else {
		opts.Verifier = gt.Some[*atsync.Verifier](nil)
	}
	if fromStart {
		opts.Cursor = gt.Some(int64(1))
	}
	client, err := streaming.NewClient(opts)
	if err != nil {
		fh.err(err)
		return
	}
	defer client.Close()
	start := time.Now()
	var n int64
	reached := false
	defer func() {
		fh.mu.Lock()
		fh.perConsume = append(fh.perConsume, n)
		if fromStart && !reached {
			fh.notCaught++
		}
		fh.mu.Unlock()
	}()
	for batch, err := range client.Events(ctx) {
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			fh.err(err)
			continue
		}
		now := time.Now()
		for _, evt := range batch {
			n++
			fh.events.Add(1)
			if evt.Commit == nil {
				continue
			}
			fh.commits.Add(1)
			if !fromStart {
				if ts, err := time.Parse(time.RFC3339Nano, evt.Commit.Time); err == nil {
					fh.mu.Lock()
					if fh.liveStart == 0 {
						fh.liveStart = evt.Seq
					}
					if len(fh.liveLag) < 2_000_000 {
						fh.liveLag = append(fh.liveLag, now.Sub(ts))
					}
					fh.mu.Unlock()
				}
			} else if !reached {
				fh.mu.Lock()
				if fh.liveStart != 0 && evt.Seq >= fh.liveStart {
					reached = true
					fh.caughtUp = append(fh.caughtUp, now.Sub(start))
				}
				fh.mu.Unlock()
			}
		}
	}
}

func (fh *firehoseStats) err(err error) {
	if strings.Contains(err.Error(), "sequence gap") {
		// Expected once per replaying consumer: cursor 1 is older than
		// the first retained seq.
		fh.gaps.Add(1)
		return
	}
	fh.errs.Add(1)
	fh.mu.Lock()
	msg := err.Error()
	if len(msg) > 160 {
		msg = msg[:160]
	}
	if len(fh.errMsgs) < 20 || fh.errMsgs[msg] > 0 {
		fh.errMsgs[msg]++
	}
	fh.mu.Unlock()
}

func (fh *firehoseStats) report(sum *summary, cfg config) {
	fh.mu.Lock()
	defer fh.mu.Unlock()
	el := time.Since(fh.started).Seconds()
	sum.Extra["firehose.events"] = fh.events.Load()
	sum.Extra["firehose.eventsPerSec"] = float64(fh.events.Load()) / el
	sum.Extra["firehose.commitsDelivered"] = fh.commits.Load()
	sum.Extra["firehose.errors"] = fh.errs.Load()
	sum.Extra["firehose.sequenceGaps"] = fh.gaps.Load()
	if len(fh.errMsgs) > 0 {
		sum.Extra["firehose.errorMsgs"] = fh.errMsgs
	}
	sort.Slice(fh.liveLag, func(i, j int) bool { return fh.liveLag[i] < fh.liveLag[j] })
	sum.Extra["firehose.liveLagMs.p50"] = pct(fh.liveLag, 0.5)
	sum.Extra["firehose.liveLagMs.p90"] = pct(fh.liveLag, 0.9)
	sum.Extra["firehose.liveLagMs.p99"] = pct(fh.liveLag, 0.99)
	sum.Extra["firehose.liveLagMs.max"] = pct(fh.liveLag, 1)
	sort.Slice(fh.caughtUp, func(i, j int) bool { return fh.caughtUp[i] < fh.caughtUp[j] })
	if len(fh.caughtUp) > 0 {
		sum.Extra["firehose.replayCatchUpMs.p50"] = pct(fh.caughtUp, 0.5)
		sum.Extra["firehose.replayCatchUpMs.max"] = pct(fh.caughtUp, 1)
	}
	sum.Extra["firehose.replayNotCaughtUp"] = fh.notCaught
	sort.Slice(fh.perConsume, func(i, j int) bool { return fh.perConsume[i] < fh.perConsume[j] })
	if len(fh.perConsume) > 0 {
		sum.Extra["firehose.eventsPerConsumer.min"] = fh.perConsume[0]
		sum.Extra["firehose.eventsPerConsumer.max"] = fh.perConsume[len(fh.perConsume)-1]
	}
}
