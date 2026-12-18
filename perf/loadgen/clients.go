package main

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
)

// A server with hundreds of thousands of accounts has tens of thousands of
// clients connected, and they all come back together after a restart.

// someAccounts picks -active accounts, the same ones in every run: those with
// more weight more likely, and those without any never, if others have some.
func someAccounts(all []*pclient.Account) []*pclient.Account {
	if pt.active <= 0 || pt.active >= len(all) {
		return all
	}
	weighted := slices.ContainsFunc(all, func(a *pclient.Account) bool { return a.Weight > 0 })
	r := rand.New(rand.NewPCG(5, 6))
	type draw struct {
		a   *pclient.Account
		key float64
	}
	draws := make([]draw, 0, len(all))
	for _, a := range all {
		w := a.Weight
		if !weighted {
			w = 1
		}
		if w > 0 {
			draws = append(draws, draw{a, r.ExpFloat64() / w})
		}
	}
	slices.SortFunc(draws, func(x, y draw) int { return cmp.Compare(x.key, y.key) })
	some := make([]*pclient.Account, min(pt.active, len(draws)))
	for i := range some {
		some[i] = draws[i].a
	}
	return some
}

// ownNet differs from run to run: the ports of closed connections stay taken
// for a minute.
var ownNet = byte(1 + os.Getpid()%250)

// dialFrom connects from the i'th loopback address: one address has too few
// ports for all clients. Both servers trust every loopback address equally.
func dialFrom(ctx context.Context, i int, host string) (net.Conn, error) {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, ownNet, byte(1+i/10_000))}, Timeout: time.Minute}
	return d.DialContext(ctx, "tcp", host)
}

var idle struct {
	conns  []net.Conn
	closed atomic.Int64
}

// openIdle opens the -idle-conns. They stay open until the program ends.
func (lg *loadgen) openIdle(ctx context.Context) error {
	if pt.idleConns == 0 {
		return nil
	}
	start := time.Now()
	host := strings.TrimPrefix(lg.cfg.pds, "http://")
	n := make([]int, pt.idleConns)
	for i := range n {
		n[i] = i
	}
	idle.conns = make([]net.Conn, len(n))
	err := forEach(ctx, n, 64, func(i int) error {
		conn, err := dialFrom(ctx, i, host)
		if err != nil {
			return err
		}
		idle.conns[i] = conn
		fmt.Fprintf(conn, "GET /xrpc/com.atproto.server.getSession HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n\r\n", host, lg.normal[i%len(lg.normal)].Token)
		resp, err := http.ReadResponse(bufio.NewReaderSize(conn, 4096), nil)
		if err != nil {
			return err
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil || resp.StatusCode != 200 {
			return fmt.Errorf("getSession on a new connection: status %d, %v", resp.StatusCode, err)
		}
		go func() {
			_, _ = conn.Read(make([]byte, 1))
			idle.closed.Add(1)
		}()
		return nil
	})
	log.Printf("%d idle connections open after %s", len(n), time.Since(start).Round(time.Millisecond))
	return err
}

type comeback struct {
	clients int
	start   time.Time
	ready   atomic.Int64
	last    atomic.Int64 // nanoseconds after start
}

// runComeback has every active account's client come back once, at a random
// time within -within. A client opens a connection, refreshes its session and
// loads what an app shows first. Then it stays connected.
func (lg *loadgen) runComeback(ctx context.Context) {
	<-lg.measuring
	cb := &comeback{clients: len(lg.normal), start: time.Now()}
	lg.back = cb
	host := strings.TrimPrefix(lg.cfg.pds, "http://")
	var wg sync.WaitGroup
	for i, a := range lg.normal {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(uint64(i), 7))
			select {
			case <-time.After(time.Duration(r.Float64() * float64(pt.within))):
			case <-ctx.Done():
				return
			}
			tr := &http.Transport{DisableCompression: true, MaxConnsPerHost: 1, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialFrom(ctx, i, host)
			}}
			defer tr.CloseIdleConnections()
			// The client's own patience. A request that takes longer is an error.
			c := &pclient.Client{Base: lg.cfg.pds, HTTP: &http.Client{Transport: tr, Timeout: time.Minute}}
			start := time.Now()
			if !lg.comeBack(ctx, c, a) {
				return
			}
			if ctx.Err() == nil {
				lg.stats.recordPart("comeback.ready", time.Since(start))
				cb.ready.Add(1)
				now := int64(time.Since(cb.start))
				for old := cb.last.Load(); old < now && !cb.last.CompareAndSwap(old, now); old = cb.last.Load() {
				}
			}
			<-ctx.Done()
		})
	}
	wg.Wait()
}

func (lg *loadgen) comeBack(ctx context.Context, c *pclient.Client, a *pclient.Account) bool {
	var out struct{ AccessJwt string }
	if lg.timed(ctx, "server.refreshSession", func() (int64, error) {
		return c.Do(ctx, pclient.Req{Method: http.MethodPost, NSID: "com.atproto.server.refreshSession", Token: a.Refresh}, &out)
	}) != nil {
		return false
	}
	for _, req := range []pclient.Req{
		{NSID: "com.atproto.server.getSession"},
		{NSID: "app.bsky.actor.getPreferences"},
		{NSID: "app.bsky.actor.getProfile", Params: url.Values{"actor": {a.DID}}},
		{NSID: "app.bsky.feed.getTimeline", Params: url.Values{"limit": {fmt.Sprint(pt.limit)}}},
		{NSID: "app.bsky.notification.getUnreadCount"},
	} {
		req.Token = out.AccessJwt
		name := strings.TrimPrefix(strings.TrimPrefix(req.NSID, "app.bsky."), "com.atproto.")
		if lg.timed(ctx, name, func() (int64, error) { return c.Do(ctx, req, nil) }) != nil {
			return false
		}
	}
	return true
}

func (cb *comeback) report(sum *summary) {
	sum.Extra["comeback.clients"] = cb.clients
	sum.Extra["comeback.ready"] = cb.ready.Load()
	sum.Extra["comeback.lastReadyS"] = time.Duration(cb.last.Load()).Seconds()
}
