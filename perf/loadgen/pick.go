package main

import (
	"cmp"
	"context"
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
)

// picker chooses accounts in proportion to their weights, or evenly when none
// has one. The weights are in the seed file, so every server that holds the
// same data gets the same skew.
type picker struct {
	accounts []*pclient.Account
	upTo     []float64 // upTo[i] is the sum of the weights of accounts[:i+1]
}

// skew is the power to which the weights are raised: 1 takes them as they are,
// 0 ignores them.
func newPicker(accounts []*pclient.Account, skew float64) *picker {
	p := &picker{accounts: accounts}
	sum := 0.0
	upTo := make([]float64, len(accounts))
	for i, a := range accounts {
		if a.Weight > 0 && skew != 0 {
			sum += math.Pow(a.Weight, skew)
		}
		upTo[i] = sum
	}
	if sum > 0 {
		p.upTo = upTo
	}
	return p
}

func (p *picker) pick(r *rand.Rand) *pclient.Account {
	if p.upTo == nil {
		return p.accounts[r.IntN(len(p.accounts))]
	}
	x := r.Float64() * p.upTo[len(p.upTo)-1]
	i := sort.Search(len(p.upTo), func(i int) bool { return p.upTo[i] > x })
	return p.accounts[min(i, len(p.accounts)-1)]
}

// shuffled returns all accounts in random order. Weights count here, too: an
// account that is picked twice as often tends to come earlier (Efraimidis and
// Spirakis: sort by an exponential time divided by the weight).
func (p *picker) shuffled() []*pclient.Account {
	at := make(map[*pclient.Account]float64, len(p.accounts))
	prev := 0.0
	for i, a := range p.accounts {
		w := 1.0
		if p.upTo != nil {
			w, prev = p.upTo[i]-prev, p.upTo[i]
		}
		at[a] = rand.ExpFloat64() / w // +Inf, last, without weight
	}
	out := slices.Clone(p.accounts)
	slices.SortFunc(out, func(a, b *pclient.Account) int { return cmp.Compare(at[a], at[b]) })
	return out
}

// sizeClass tells whether a first write is slow because the repo is large.
func sizeClass(records int) string {
	switch {
	case records <= 100:
		return "to100records"
	case records <= 10_000:
		return "to10000records"
	}
	return "over10000records"
}

// runColdCreates sends one createRecord to each of cfg.n accounts (0: all), in
// random order, and then ends the run. After a fresh start it is the first
// write of each, so it costs what a server needs to open a repo.
func (lg *loadgen) runColdCreates(ctx context.Context) {
	<-lg.measuring
	order := lg.any.shuffled()
	if lg.cfg.n > 0 && lg.cfg.n < len(order) {
		order = order[:lg.cfg.n]
	}
	var next atomic.Int64
	ctx, done := context.WithCancel(ctx)
	defer done()
	lg.runWorkers(ctx, func(ctx context.Context, r *rand.Rand) {
		i := int(next.Add(1)) - 1
		if i >= len(order) {
			done()
			return
		}
		// Not ctx: the last requests of the others must not be cut off.
		start := time.Now()
		if lg.createRecord(context.WithoutCancel(ctx), r, order[i]) == nil {
			lg.stats.recordPart("cold."+sizeClass(order[i].Records), time.Since(start))
		}
	})
}
