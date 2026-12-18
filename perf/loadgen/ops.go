package main

import (
	"context"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
)

type opFunc func(ctx context.Context, r *rand.Rand)

// workload returns the function that runs the named workload until its
// context ends, or nil if there is none.
func (lg *loadgen) workload(name string) func(ctx context.Context) {
	workers := func(op opFunc) func(context.Context) {
		return func(ctx context.Context) { lg.runWorkers(ctx, op) }
	}
	switch name {
	case "writes":
		return workers(lg.writeOp)
	case "creates":
		// Single creates spread over the normal repos, so writers
		// share nothing but SQLite's writer.
		return workers(func(ctx context.Context, r *rand.Rand) {
			lg.createRecord(ctx, r, lg.any.pick(r))
		})
	case "cold-creates":
		return lg.runColdCreates
	case "same-creates":
		return lg.runSameCreates
	case "cold-gets":
		return lg.runColdGets
	case "cold-exports":
		return lg.runColdExports
	case "cold-lists":
		return lg.runColdLists
	case "sync-reads":
		return workers(lg.readOp)
	case "spaces":
		return workers(lg.spaceOp)
	case "firehose":
		return lg.runFirehose
	case "mixed":
		return lg.runMixed
	case "prod":
		return lg.runProd
	}
	if op, ok := strings.CutPrefix(name, "op:"); ok {
		if fn := lg.singleOp(op); fn != nil {
			return workers(fn)
		}
	}
	return lg.passthroughWorkload(name)
}

// singleOp is one operation on its own, for measuring the latency and cost of
// a single endpoint.
func (lg *loadgen) singleOp(name string) opFunc {
	acct := func(r *rand.Rand) *pclient.Account { return lg.any.pick(r) }
	spaceAt := func(n int) opFunc {
		return func(ctx context.Context, r *rand.Rand) { lg.spaceOpN(ctx, r, n) }
	}
	switch name {
	case "space.listRecords.self":
		return spaceAt(0)
	case "space.listRecords.cred":
		return spaceAt(35)
	case "space.getDelegationToken":
		return spaceAt(60)
	case "space.putRecord":
		return spaceAt(68)
	case "space.authorizeSpaceSync":
		return spaceAt(75)
	case "space.getRecord.cred":
		return spaceAt(79)
	case "space.listRepoOps":
		return spaceAt(88)
	case "createRecord":
		return func(ctx context.Context, r *rand.Rand) { lg.createRecord(ctx, r, acct(r)) }
	case "createRecord.one": // every client writes to the same account
		return func(ctx context.Context, r *rand.Rand) { lg.createRecord(ctx, r, lg.normal[0]) }
	case "createRecord.big": // likewise, and it is the largest
		return func(ctx context.Context, r *rand.Rand) { lg.createRecord(ctx, r, lg.big[len(lg.big)-1]) }
	case "getLatestCommit":
		return func(ctx context.Context, r *rand.Rand) {
			lg.get(ctx, "sync.getLatestCommit", "com.atproto.sync.getLatestCommit", url.Values{"did": {acct(r).DID}})
		}
	case "repo.getRecord":
		return func(ctx context.Context, r *rand.Rand) {
			k := lg.pickKnown(r)
			lg.get(ctx, "repo.getRecord", "com.atproto.repo.getRecord", url.Values{"repo": {k.did}, "collection": {k.collection}, "rkey": {k.rkey}})
		}
	case "sync.getRecord":
		return func(ctx context.Context, r *rand.Rand) {
			k := lg.pickKnown(r)
			lg.get(ctx, "sync.getRecord", "com.atproto.sync.getRecord", url.Values{"did": {k.did}, "collection": {k.collection}, "rkey": {k.rkey}})
		}
	case "repo.listRecords":
		return func(ctx context.Context, r *rand.Rand) {
			lg.get(ctx, "repo.listRecords", "com.atproto.repo.listRecords", url.Values{"repo": {acct(r).DID}, "collection": {"app.bsky.feed.post"}, "limit": {"50"}})
		}
	case "getSession":
		return func(ctx context.Context, r *rand.Rand) {
			a := acct(r)
			lg.timed(ctx, "server.getSession", func() (int64, error) {
				return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.server.getSession", Token: a.Token}, nil)
			})
		}
	case "describeServer":
		return func(ctx context.Context, r *rand.Rand) {
			lg.get(ctx, "server.describeServer", "com.atproto.server.describeServer", nil)
		}
	case "health":
		return func(ctx context.Context, r *rand.Rand) { lg.get(ctx, "_health", "_health", nil) }
	case "getRepo":
		return func(ctx context.Context, r *rand.Rand) { lg.getRepo(ctx, acct(r)) }
	case "getRepo.big":
		return func(ctx context.Context, r *rand.Rand) { lg.getRepo(ctx, lg.big[len(lg.big)-1]) }
	}
	return nil
}

// getRepo exports a repo, recording the time to the first body byte apart
// from the whole download.
func (lg *loadgen) getRepo(ctx context.Context, a *pclient.Account) error {
	name := "sync.getRepo(" + a.Kind + ")"
	var first time.Duration
	start := time.Now()
	err := lg.timed(ctx, name, func() (int64, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, lg.c.Base+"/xrpc/com.atproto.sync.getRepo?did="+url.QueryEscape(a.DID), nil)
		if err != nil {
			return 0, err
		}
		if lg.cfg.gzip {
			req.Header.Set("Accept-Encoding", "gzip")
		}
		resp, err := lg.c.HTTP.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return 0, &pclient.Error{Status: resp.StatusCode}
		}
		var b [1]byte
		if _, err := io.ReadFull(resp.Body, b[:]); err != nil {
			return 0, err
		}
		first = time.Since(start)
		n, err := io.Copy(io.Discard, resp.Body)
		return n + 1, err
	})
	if err == nil {
		lg.stats.recordPart(name+".ttfb", first)
	}
	return err
}

// runProd is shaped like the production server's traffic: mostly space reads and delegation
// tokens, a few sync reads, the odd write, and 20 relays on the firehose. Use
// it with -rate.
func (lg *loadgen) runProd(ctx context.Context) {
	lg.withConsumers(ctx, 20, func() {
		lg.runWorkers(ctx, func(ctx context.Context, r *rand.Rand) {
			switch n := r.IntN(1000); {
			case n < 800:
				lg.spaceOp(ctx, r)
			case n < 970:
				lg.readOp(ctx, r)
			default:
				lg.createRecord(ctx, r, lg.any.pick(r))
			}
		})
	})
}
