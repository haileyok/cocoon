package main

import (
	"context"
	"math"
	"math/rand/v2"
	"sort"
	"sync/atomic"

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

// runColdCreates sends one createRecord to each of cfg.n accounts (0: all), in
// random order, and then ends the run. After a fresh start it is the first
// write of each, so it costs what a server needs to open a repo.
func (lg *loadgen) runColdCreates(ctx context.Context) {
	<-lg.measuring
	order := rand.Perm(len(lg.normal))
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
		lg.createRecord(context.WithoutCancel(ctx), r, lg.normal[order[i]])
	})
}
