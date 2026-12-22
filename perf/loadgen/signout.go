package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
)

// pt:signout ends sessions that were made beforehand (from write-combine's load generator).
var (
	signOuts      = flag.Int("signouts", 6000, "pt:signout: how many sessions to end; the run is over when there are none left")
	sessionsToEnd chan string
)

func (lg *loadgen) prepareSignOuts(ctx context.Context) error {
	sessionsToEnd = make(chan string, *signOuts)
	// In the reference each refresh makes a token that is ended by itself, which is cheaper than signing in.
	var health struct{ Version string }
	if err := lg.c.GetJSON(ctx, "/xrpc/_health", &health); err != nil {
		return err
	}
	chain := !strings.HasPrefix(health.Version, "cocoon")
	start := time.Now()
	accounts := lg.normal[:min(200, len(lg.normal))] // the first token of each costs a password hash in both servers
	each := (*signOuts + len(accounts) - 1) / len(accounts)
	err := forEach(ctx, accounts, 32, func(a *pclient.Account) error {
		last := ""
		for range each {
			var out struct{ RefreshJwt string }
			req := pclient.Req{NSID: "com.atproto.server.createSession", Body: map[string]string{"identifier": a.DID, "password": a.Password}}
			if chain && last != "" {
				req = pclient.Req{Method: http.MethodPost, NSID: "com.atproto.server.refreshSession", Token: last}
			}
			if _, err := lg.c.Do(ctx, req, &out); err != nil {
				return err
			}
			last = out.RefreshJwt
			select {
			case sessionsToEnd <- last:
			default:
				return nil
			}
		}
		return nil
	})
	log.Printf("prepared %d sign-outs in %s", len(sessionsToEnd), time.Since(start).Round(time.Millisecond))
	return err
}

func (lg *loadgen) runSignOuts(ctx context.Context) {
	var wg sync.WaitGroup
	for range lg.cfg.concurrency {
		wg.Go(func() {
			for ctx.Err() == nil {
				select {
				case token := <-sessionsToEnd:
					lg.timed(ctx, "server.deleteSession", func() (int64, error) {
						return lg.c.Do(ctx, pclient.Req{Method: http.MethodPost, NSID: "com.atproto.server.deleteSession", Token: token}, nil)
					})
				default:
					return
				}
			}
		})
	}
	wg.Wait()
}
