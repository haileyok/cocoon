package dpop

import (
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"testing"
)

// The cache against an exact model: two pools, random generations, time that jumps, few
// identifiers so that they repeat, and limits that are reached often.
func TestReplayCacheAgainstModel(t *testing.T) {
	type entry struct {
		gen  int64
		pool int
		ns   string
	}
	tooHigh, full, repeated, ended, stored := 0, 0, 0, 0, 0
	for seed := range uint64(20) {
		rng := rand.New(rand.NewPCG(seed, 9))
		oldest := int64(100)
		sets := 3 + rng.IntN(3)
		limits := []ReplayLimits{
			{Bytes: sets*holderBytes + replayEntryBytes*(50+rng.IntN(3000)), FreeShare: 1 + rng.IntN(16), MaxPerNamespace: rng.IntN(2) * (1 + rng.IntN(100))},
			{Max: 1 + rng.IntN(500), MaxPerNamespace: 1 + rng.IntN(100)},
		}
		r := NewReplayCache(func() int64 { return oldest }, slog.New(slog.DiscardHandler), ReplayPool{Name: "a", ReplayLimits: limits[0]}, ReplayPool{Name: "b", ReplayLimits: limits[1]})
		model := map[string]entry{}
		ids := 200 + rng.IntN(6000)
		for op := range 6000 {
			if rng.IntN(400) == 0 {
				oldest += int64(rng.IntN(4))
				for k, e := range model {
					if e.gen < oldest {
						delete(model, k)
					}
				}
			}
			key, ns, pool := fmt.Sprint("j", rng.IntN(ids)), fmt.Sprint("n", rng.IntN(1+rng.IntN(60))), rng.IntN(2)
			gen := oldest - 1 + int64(rng.IntN(sets+1))
			held, all, gens := 0, 0, map[int64]bool{}
			for _, e := range model {
				if e.pool == pool {
					all++
					gens[e.gen] = true
					if e.ns == ns {
						held++
					}
				}
			}
			unique, err := r.Unique(pool, ns, key, gen)
			_, used := model[key]
			l := limits[pool]
			var fits bool
			if l.Bytes == 0 {
				fits = all < l.Max && held < l.MaxPerNamespace
			} else {
				gens[gen] = true
				room := (l.Bytes-len(gens)*holderBytes)/replayEntryBytes - all
				fits = room > 0 && held < room/l.FreeShare && (l.MaxPerNamespace == 0 || held < l.MaxPerNamespace)
			}
			at := fmt.Sprintf("seed %d op %d: %v %v, used %v, fits %v", seed, op, unique, err, used, fits)
			switch {
			case gen < oldest:
				ended++
				if !errors.Is(err, ErrCredentialEnded) {
					t.Fatal(at)
				}
			case used:
				repeated++
				if unique || err != nil {
					t.Fatal(at)
				}
			case !fits:
				full++
				if !errors.Is(err, ErrReplayCacheFull) {
					t.Fatal(at)
				}
			case errors.Is(err, ErrReplayCacheFull):
				tooHigh++ // shares its counters
			case !unique || err != nil:
				t.Fatal(at)
			default:
				stored++
				model[key] = entry{gen, pool, ns}
			}
			n := [2]int{}
			for _, e := range model {
				n[e.pool]++
			}
			if op%50 == 0 && err == nil && (r.Len(0) != n[0] || r.Len(1) != n[1]) {
				t.Fatalf("%s: %d and %d counted, want %v", at, r.Len(0), r.Len(1), n)
			}
		}
		oldest += 100
		_, _ = r.Unique(0, "", "last", oldest-1)
		if r.Len(0) != 0 || r.Len(1) != 0 || len(r.sets) != 0 || r.pools[0].sets != 0 || r.pools[1].sets != 0 {
			t.Fatalf("seed %d: something is left after all has ended: %d %d %d sets", seed, r.Len(0), r.Len(1), len(r.sets))
		}
	}
	t.Logf("%d stored, %d repeated, %d ended, %d full, %d refused for shared counters", stored, repeated, ended, full, tooHigh)
	if stored < 1000 || repeated < 1000 || ended < 1000 || full < 1000 || tooHigh > 5 {
		t.Error("not enough of each, or too many refused")
	}
}
