package main

import (
	"context"
	"math/rand/v2"
	"strings"

	"github.com/haileyok/cocoon/perf/internal/pclient"
	"github.com/haileyok/cocoon/perf/internal/records"
)

// pickWriter chooses the account to write to: a few hot repos (so writes to
// one repo contend), occasionally a very large repo, otherwise any account.
func (lg *loadgen) pickWriter(r *rand.Rand) *pclient.Account {
	f := r.Float64()
	switch {
	case f < lg.cfg.hotFrac:
		return lg.normal[r.IntN(min(3, len(lg.normal)))]
	case f < lg.cfg.hotFrac+lg.cfg.bigFrac && len(lg.big) > 0:
		return lg.big[r.IntN(len(lg.big))]
	default:
		return lg.any.pick(r)
	}
}

func (lg *loadgen) remember(did, path string) {
	lg.createdMu.Lock()
	lg.created[did] = append(lg.created[did], path)
	lg.createdMu.Unlock()
}

// takeCreated removes and returns a record this run created in did's repo.
func (lg *loadgen) takeCreated(r *rand.Rand, did string) (string, bool) {
	lg.createdMu.Lock()
	defer lg.createdMu.Unlock()
	xs := lg.created[did]
	if len(xs) == 0 {
		return "", false
	}
	i := r.IntN(len(xs))
	p := xs[i]
	xs[i] = xs[len(xs)-1]
	lg.created[did] = xs[:len(xs)-1]
	return p, true
}

func (lg *loadgen) peekCreated(r *rand.Rand, did string) (string, bool) {
	lg.createdMu.Lock()
	defer lg.createdMu.Unlock()
	xs := lg.created[did]
	if len(xs) == 0 {
		return "", false
	}
	return xs[r.IntN(len(xs))], true
}

func (lg *loadgen) createRecord(ctx context.Context, r *rand.Rand, a *pclient.Account) error {
	col, rec := records.Random(r, nil)
	rkey := lg.tids.Next()
	err := lg.timed(ctx, "repo.createRecord", func() (int64, error) {
		return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.createRecord", Token: a.Token, Body: map[string]any{
			"repo": a.DID, "collection": col, "rkey": rkey, "record": rec,
		}}, nil)
	})
	if err == nil {
		lg.remember(a.DID, col+"/"+rkey)
	}
	return err
}

func (lg *loadgen) writeOp(ctx context.Context, r *rand.Rand) {
	a := lg.pickWriter(r)
	switch n := r.IntN(100); {
	case n < 40:
		lg.createRecord(ctx, r, a)
	case n < 65:
		// A batch of 1-10 writes, mostly creates, with updates and deletes
		// of records this run created.
		k := 1 + r.IntN(10)
		var writes []map[string]any
		var made, freed []string
		for range k {
			switch m := r.IntN(10); {
			case m < 2:
				if p, ok := lg.takeCreated(r, a.DID); ok {
					col, rkey, _ := strings.Cut(p, "/")
					writes = append(writes, map[string]any{"$type": "com.atproto.repo.applyWrites#delete", "collection": col, "rkey": rkey})
					freed = append(freed, p)
					continue
				}
			case m < 4:
				if p, ok := lg.takeCreated(r, a.DID); ok {
					col, rkey, _ := strings.Cut(p, "/")
					rec := records.ForCollection(r, col)
					writes = append(writes, map[string]any{"$type": "com.atproto.repo.applyWrites#update", "collection": col, "rkey": rkey, "value": rec})
					made = append(made, p)
					continue
				}
			}
			col, rec := records.Random(r, nil)
			rkey := lg.tids.Next()
			writes = append(writes, map[string]any{"$type": "com.atproto.repo.applyWrites#create", "collection": col, "rkey": rkey, "value": rec})
			made = append(made, col+"/"+rkey)
		}
		err := lg.timed(ctx, "repo.applyWrites", func() (int64, error) {
			return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.applyWrites", Token: a.Token, Body: map[string]any{"repo": a.DID, "writes": writes}}, nil)
		})
		if err == nil {
			for _, p := range made {
				lg.remember(a.DID, p)
			}
		} else {
			// Put back what the failed batch would have deleted.
			for _, p := range freed {
				lg.remember(a.DID, p)
			}
		}
	case n < 80:
		// putRecord: update a record this run created, else the profile.
		col, rkey := "app.bsky.actor.profile", "self"
		var rec map[string]any
		if p, ok := lg.peekCreated(r, a.DID); ok && r.IntN(2) == 0 {
			col, rkey, _ = strings.Cut(p, "/")
			rec = records.ForCollection(r, col)
		} else {
			rec = records.Profile(r, a.Handle, nil)
		}
		lg.timed(ctx, "repo.putRecord", func() (int64, error) {
			return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.putRecord", Token: a.Token, Body: map[string]any{
				"repo": a.DID, "collection": col, "rkey": rkey, "record": rec,
			}}, nil)
		})
	default:
		p, ok := lg.takeCreated(r, a.DID)
		if !ok {
			lg.createRecord(ctx, r, a)
			return
		}
		col, rkey, _ := strings.Cut(p, "/")
		if lg.timed(ctx, "repo.deleteRecord", func() (int64, error) {
			return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.deleteRecord", Token: a.Token, Body: map[string]any{
				"repo": a.DID, "collection": col, "rkey": rkey,
			}}, nil)
		}) != nil {
			lg.remember(a.DID, p)
		}
	}
}
