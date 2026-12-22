package main

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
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
func (p *picker) shuffled(r *rand.Rand) []*pclient.Account {
	at := make(map[*pclient.Account]float64, len(p.accounts))
	prev := 0.0
	for i, a := range p.accounts {
		w := 1.0
		if p.upTo != nil {
			w, prev = p.upTo[i]-prev, p.upTo[i]
		}
		at[a] = r.ExpFloat64() / w // +Inf, last, without weight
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
// an order that is random but always the same, and then ends the run. After a
// fresh start it is the first write of each, so it costs what a server needs to
// open a repo.
func (lg *loadgen) runColdCreates(ctx context.Context) {
	<-lg.measuring
	order := lg.any.shuffled(rand.New(rand.NewPCG(1, 3)))
	if lg.cfg.n > 0 && lg.cfg.n < len(order) {
		order = order[:lg.cfg.n]
	}
	lg.runEach(ctx, len(order), func(ctx context.Context, r *rand.Rand, i int) {
		start := time.Now()
		if lg.createRecord(ctx, r, order[i]) == nil {
			lg.stats.recordPart("cold."+sizeClass(order[i].Records), time.Since(start))
		}
	})
}

// runSameCreates sends the creates number cfg.from to cfg.from+cfg.n of a list
// that is always the same, and then ends the run. With a fixed time instead, a
// slower server gets the harder creates: more of them are the first for their
// account, which costs more than the later ones.
func (lg *loadgen) runSameCreates(ctx context.Context) {
	<-lg.measuring
	lg.runEach(ctx, lg.cfg.n, func(ctx context.Context, r *rand.Rand, i int) {
		_ = lg.createRecord(ctx, r, lg.any.pick(rand.New(rand.NewPCG(1, uint64(lg.cfg.from+i)))))
	})
}

// runColdGets reads each record of the file cfg.keys once, in its order, and
// then ends the run. So two servers do the same work from the same state, which
// they don't in the same time: the faster one has more in memory sooner.
func (lg *loadgen) runColdGets(ctx context.Context) {
	<-lg.measuring
	lg.runEach(ctx, len(lg.keys), func(ctx context.Context, _ *rand.Rand, i int) {
		k := lg.keys[i]
		lg.get(ctx, "repo.getRecord", "com.atproto.repo.getRecord", url.Values{"repo": {k.did}, "collection": {k.collection}, "rkey": {k.rkey}})
	})
}

// runColdLists asks for the first page of each collection in cfg.keys once, or
// each of cfg.n accounts (0: all) for its last posts, and then ends the run.
// Those accounts are drawn without weights, and the same ones each time.
func (lg *loadgen) runColdLists(ctx context.Context) {
	<-lg.measuring
	lists := lg.keys
	if lg.cfg.keys == "" {
		for _, i := range rand.New(rand.NewPCG(1, 1)).Perm(len(lg.seed.Accounts)) {
			lists = append(lists, knownRecord{did: lg.seed.Accounts[i].DID, collection: "app.bsky.feed.post"})
		}
		if lg.cfg.n > 0 && lg.cfg.n < len(lists) {
			lists = lists[:lg.cfg.n]
		}
	}
	lg.runEach(ctx, len(lists), func(ctx context.Context, _ *rand.Rand, i int) {
		lg.get(ctx, "repo.listRecords", "com.atproto.repo.listRecords", url.Values{"repo": {lists[i].did}, "collection": {lists[i].collection}, "limit": {"50"}})
	})
}

// runColdExports downloads the repos of cfg.n accounts once each, and then ends
// the run: every tenth is one of the very large ones and, after those, the
// largest that is left, the others are drawn without weights. They are the same
// ones each time.
func (lg *loadgen) runColdExports(ctx context.Context) {
	<-lg.measuring
	r := rand.New(rand.NewPCG(1, 2))
	var large, others []*pclient.Account
	for _, i := range r.Perm(len(lg.big)) {
		large = append(large, lg.big[i])
	}
	for _, i := range r.Perm(len(lg.normal)) {
		others = append(others, lg.normal[i])
	}
	large = append(large, slices.SortedStableFunc(slices.Values(others), func(a, b *pclient.Account) int { return b.Records - a.Records })...)
	n := len(large)
	if lg.cfg.n > 0 {
		n = min(n, lg.cfg.n)
	}
	var order []*pclient.Account
	taken := map[*pclient.Account]bool{}
	for len(order) < n {
		from := &others
		if len(order)%10 == 0 || len(others) == 0 {
			from = &large
		}
		a := (*from)[0]
		*from = (*from)[1:]
		if !taken[a] {
			taken[a] = true
			order = append(order, a)
		}
	}
	lg.runEach(ctx, len(order), func(ctx context.Context, _ *rand.Rand, i int) {
		start := time.Now()
		if lg.getRepo(ctx, order[i]) == nil {
			lg.stats.recordPart("cold."+sizeClass(order[i].Records), time.Since(start))
		}
	})
}

// keepExporting downloads one large repo after another until ctx is done.
func (lg *loadgen) keepExporting(ctx context.Context, i int) {
	for ; ctx.Err() == nil; i++ {
		a := lg.big[i%len(lg.big)]
		start := time.Now()
		if _, err := lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.sync.getRepo", Params: url.Values{"did": {a.DID}}}, nil); err == nil {
			lg.stats.recordPart("beside.getRepo", time.Since(start))
		}
	}
}

// runEach has the workers do fn once for each of 0 to n-1, and then returns.
func (lg *loadgen) runEach(ctx context.Context, n int, fn func(ctx context.Context, r *rand.Rand, i int)) {
	var next atomic.Int64
	ctx, done := context.WithCancel(ctx)
	defer done()
	lg.runWorkers(ctx, func(ctx context.Context, r *rand.Rand) {
		i := int(next.Add(1)) - 1
		if i >= n {
			done()
			return
		}
		// Not ctx: the last requests of the others must not be cut off.
		fn(context.WithoutCancel(ctx), r, i)
	})
}

// loadKeys reads a file with one record a line: DID, collection and rkey.
func loadKeys(path string, n int) ([]knownRecord, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keys []knownRecord
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, fmt.Errorf("%s: line %d has %d fields, not 3", path, len(keys)+1, len(f))
		}
		if keys = append(keys, knownRecord{did: f[0], collection: f[1], rkey: f[2]}); len(keys) == n {
			break
		}
	}
	return keys, nil
}
