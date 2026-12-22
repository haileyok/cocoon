package main

import (
	"context"
	"fmt"
	"log"
	"math/rand/v2"
	"net/url"
	"strings"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
)

type listRecordsOut struct {
	Cursor  string `json:"cursor"`
	Records []struct {
		URI  string `json:"uri"`
		CID  string `json:"cid"`
		Rkey string `json:"rkey"` // space listRecords returns rkey, not uri

	} `json:"records"`
}

// setupReads collects existing records (URI and CID) to read back.
func (lg *loadgen) setupReads(ctx context.Context) error {
	t := time.Now()
	type res struct{ recs []knownRecord }
	accounts := lg.seed.Accounts
	for _, a := range accounts {
		if len(a.Sample) > 0 {
			lg.sampled = true
			return nil
		}
	}
	out := make(chan res, len(accounts))
	err := forEach(ctx, accounts, 16, func(a *pclient.Account) error {
		var recs []knownRecord
		for _, col := range []string{"app.bsky.feed.post", "app.bsky.feed.like", "app.bsky.graph.follow"} {
			var lr listRecordsOut
			if _, err := lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.listRecords", Params: url.Values{
				"repo": {a.DID}, "collection": {col}, "limit": {"100"},
			}}, &lr); err != nil {
				return fmt.Errorf("listRecords %s: %w", a.Handle, err)
			}
			for _, rec := range lr.Records {
				parts := strings.Split(strings.TrimPrefix(rec.URI, "at://"), "/")
				if len(parts) == 3 {
					recs = append(recs, knownRecord{did: parts[0], collection: parts[1], rkey: parts[2], cid: rec.CID})
				}
			}
		}
		out <- res{recs}
		return nil
	})
	close(out)
	if err != nil {
		return err
	}
	for r := range out {
		lg.known = append(lg.known, r.recs...)
	}
	log.Printf("collected %d known records in %s", len(lg.known), time.Since(t).Round(time.Millisecond))
	if len(lg.known) == 0 {
		return fmt.Errorf("no records found; is the PDS seeded?")
	}
	return nil
}

func (lg *loadgen) pickKnown(r *rand.Rand) knownRecord {
	for lg.sampled {
		if a := lg.pickReadAccount(r); len(a.Sample) > 0 {
			s := a.Sample[r.IntN(len(a.Sample))]
			return knownRecord{did: a.DID, collection: s[0], rkey: s[1], cid: s[2]}
		}
	}
	// Mostly normal accounts; the big repos' records sit in the same list,
	// so weight by picking uniformly (each account contributed <= 300).
	return lg.known[r.IntN(len(lg.known))]
}

func (lg *loadgen) pickReadAccount(r *rand.Rand) *pclient.Account {
	if len(lg.big) > 0 && r.Float64() < lg.cfg.bigFrac {
		return lg.big[r.IntN(len(lg.big))]
	}
	return lg.any.pick(r)
}

func (lg *loadgen) get(ctx context.Context, name, nsid string, params url.Values) error {
	return lg.timed(ctx, name, func() (int64, error) {
		req := pclient.Req{NSID: nsid, Params: params}
		if lg.cfg.gzip {
			req.Headers = map[string]string{"Accept-Encoding": "gzip"}
		}
		return lg.c.Do(ctx, req, nil)
	})
}

func (lg *loadgen) readOp(ctx context.Context, r *rand.Rand) {
	switch n := r.IntN(100); {
	case n < 25:
		k := lg.pickKnown(r)
		lg.get(ctx, "sync.getRecord", "com.atproto.sync.getRecord", url.Values{"did": {k.did}, "collection": {k.collection}, "rkey": {k.rkey}})
	case n < 45:
		k := lg.pickKnown(r)
		lg.get(ctx, "repo.getRecord", "com.atproto.repo.getRecord", url.Values{"repo": {k.did}, "collection": {k.collection}, "rkey": {k.rkey}})
	case n < 60:
		a := lg.pickReadAccount(r)
		col := []string{"app.bsky.feed.post", "app.bsky.feed.like", "app.bsky.graph.follow", "app.bsky.feed.repost"}[r.IntN(4)]
		cursor := ""
		for page := 0; page < 3 && ctx.Err() == nil; page++ {
			p := url.Values{"repo": {a.DID}, "collection": {col}, "limit": {"100"}}
			if cursor != "" {
				p.Set("cursor", cursor)
			}
			var lr listRecordsOut
			if lg.timed(ctx, "repo.listRecords", func() (int64, error) {
				return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.listRecords", Params: p}, &lr)
			}) != nil || lr.Cursor == "" {
				break
			}
			cursor = lr.Cursor
		}
	case n < 70:
		// getBlocks: 1-20 record blocks from one repo.
		k := lg.pickKnown(r)
		p := url.Values{"did": {k.did}}
		want := 1 + r.IntN(20)
		for i := 0; i < want*4 && len(p["cids"]) < want && !lg.sampled; i++ {
			o := lg.pickKnown(r)
			if o.did == k.did {
				p.Add("cids", o.cid)
			}
		}
		if lg.sampled {
			for _, s := range lg.byDID[k.did].Sample {
				p.Add("cids", s[2])
			}
		}
		if len(p["cids"]) == 0 {
			p.Add("cids", k.cid)
		}
		lg.get(ctx, "sync.getBlocks", "com.atproto.sync.getBlocks", p)
	case n < 80:
		a := lg.pickReadAccount(r)
		lg.get(ctx, "sync.getLatestCommit", "com.atproto.sync.getLatestCommit", url.Values{"did": {a.DID}})
	case n < 85:
		a := lg.pickReadAccount(r)
		lg.get(ctx, "repo.describeRepo", "com.atproto.repo.describeRepo", url.Values{"repo": {a.DID}})
	case n < 93:
		a := lg.any.pick(r)
		bs := lg.seed.Blobs[a.DID]
		if len(bs) == 0 {
			return
		}
		lg.get(ctx, "sync.getBlob", "com.atproto.sync.getBlob", url.Values{"did": {a.DID}, "cid": {bs[r.IntN(len(bs))]}})
	default:
		if len(lg.big) > 0 && r.IntN(10) == 0 {
			a := lg.big[r.IntN(len(lg.big))]
			lg.get(ctx, "sync.getRepo(big:"+a.Handle+")", "com.atproto.sync.getRepo", url.Values{"did": {a.DID}})
			return
		}
		a := lg.any.pick(r)
		lg.get(ctx, "sync.getRepo", "com.atproto.sync.getRepo", url.Values{"did": {a.DID}})
	}
}
