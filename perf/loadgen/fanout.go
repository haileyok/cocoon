package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// fanout counts what subscribeRepos consumers get. Its consumers do as little
// as they can, so that a thousand of them fit next to the server: they find
// where frames begin and end, and read the time in some of them.
type fanout struct {
	start     time.Time
	events    atomic.Int64
	bytes     atomic.Int64
	reads     atomic.Int64
	fragments atomic.Int64 // before the last of a message
	measuring atomic.Bool
	mu        sync.Mutex
	lag       []time.Duration
	perConn   []int64
	lost      map[string]int

	// For pt:replay: each consumer starts at the first event, and is done when
	// it gets one that is newer than its connection.
	fromStart bool
	replays   []time.Duration
	replayed  []int64
}

// lagEvery is how many events go by for each whose delay is measured.
const lagEvery = 16

// runFanout connects -consumers consumers and writes records, -writers at once
// or at -write-rate.
func (lg *loadgen) runFanout(ctx context.Context, fromStart bool) {
	f := &fanout{lost: map[string]int{}, fromStart: fromStart}
	lg.fan = f
	var ready, all sync.WaitGroup
	for i := range lg.cfg.consumers + pt.stalled {
		ready.Add(1)
		all.Go(func() {
			err := f.consume(ctx, lg.cfg.pds, i >= lg.cfg.consumers, &ready)
			if ctx.Err() == nil {
				f.mu.Lock()
				f.lost[fmt.Sprintf("%.100s", fmt.Sprint(err))]++
				f.mu.Unlock()
			}
		})
		if i%50 == 49 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	ready.Wait()
	log.Printf("%d consumers connected", lg.cfg.consumers)
	// The same writers as the firehose workload's, at a rate or not.
	rate := lg.cfg.rate
	lg.cfg.rate = lg.cfg.writeRate
	workers := lg.cfg.concurrency
	lg.cfg.concurrency = lg.cfg.writers
	lg.withProbe(ctx, func() {
		lg.runWorkers(ctx, func(ctx context.Context, r *rand.Rand) { lg.createRecord(ctx, r, lg.anyone(r)) })
	})
	lg.cfg.rate, lg.cfg.concurrency = rate, workers
	all.Wait()
}

func (f *fanout) resetWindow() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.start = time.Now()
	f.events.Store(0)
	f.bytes.Store(0)
	f.reads.Store(0)
	f.fragments.Store(0)
	f.lag = nil
	f.measuring.Store(true)
}

func (f *fanout) consume(ctx context.Context, pds string, stalled bool, ready *sync.WaitGroup) error {
	once := sync.OnceFunc(ready.Done)
	defer once()
	host := strings.TrimPrefix(pds, "http://")
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", host)
	if err != nil {
		return err
	}
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	defer conn.Close()
	query := ""
	if f.fromStart {
		query = "?cursor=0"
	}
	began := time.Now()
	fmt.Fprintf(conn, "GET /xrpc/com.atproto.sync.subscribeRepos%s HTTP/1.1\r\nHost: %s\r\nUser-Agent: perf\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", query, host)
	r := bufio.NewReaderSize(countReads{conn, f}, 256<<10)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	once()
	if stalled {
		// Little fits into its buffer, so the server notices soon.
		if err := conn.(*net.TCPConn).SetReadBuffer(64 << 10); err != nil {
			return err
		}
		if pt.stalledAt == 0 {
			<-ctx.Done()
			return nil
		}
		for {
			if _, err := io.CopyN(io.Discard, conn, int64(pt.stalledAt/10)); err != nil {
				return nil // the end of the run, or the server gave it up
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	var mine, all int64
	replaying := f.fromStart
	var lag []time.Duration
	measuring := false
	defer func() {
		f.mu.Lock()
		f.lag = append(f.lag, lag...)
		f.perConn = append(f.perConn, mine)
		f.mu.Unlock()
	}()
	for {
		head, err := r.Peek(2)
		if err != nil {
			return err
		}
		head0, size, n := head[0], int(head[1]&127), 2
		opcode := head0 & 15
		switch size {
		case 126:
			n = 4
		case 127:
			n = 10
		}
		if n > 2 {
			if head, err = r.Peek(n); err != nil {
				return err
			}
			size = int(binary.BigEndian.Uint16(head[2:]))
			if n == 10 {
				size = int(binary.BigEndian.Uint64(head[2:]))
			}
		}
		if _, err := r.Discard(n); err != nil {
			return err
		}
		if m := f.measuring.Load(); m != measuring {
			measuring, mine, lag = m, 0, nil
		}
		switch opcode {
		case 8:
			reason, _ := io.ReadAll(io.LimitReader(r, int64(size)))
			return fmt.Errorf("closed: %q", reason)
		case 9:
			if _, err := conn.Write([]byte{0x8a, 0x80, 0, 0, 0, 0}); err != nil {
				return err
			}
		default:
			f.bytes.Add(int64(size))
			if head0&0x80 != 0 { // the last fragment of a message
				mine++
				all++
				f.events.Add(1)
			} else {
				f.fragments.Add(1)
			}
			if opcode != 0 && (replaying || mine%lagEvery == 0) && size <= r.Size() {
				frame, err := r.Peek(size)
				if err != nil {
					return err
				}
				if at, ok := eventTime(frame); ok && replaying && at.After(began) {
					replaying = false
					f.mu.Lock()
					f.replays = append(f.replays, time.Since(began))
					f.replayed = append(f.replayed, all)
					f.mu.Unlock()
				} else if ok && !replaying {
					lag = append(lag, time.Since(at))
				}
			}
		}
		if _, err := r.Discard(size); err != nil {
			return err
		}
	}
}

// eventTime finds the time of an event in its DAG-CBOR: the key "time" and a
// text of 24 bytes.
func eventTime(frame []byte) (time.Time, bool) {
	_, rest, ok := bytes.Cut(frame, []byte("dtimex\x18"))
	if !ok || len(rest) < 24 {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02T15:04:05.000Z", string(rest[:24]))
	return t, err == nil
}

type countReads struct {
	net.Conn
	f *fanout
}

func (c countReads) Read(p []byte) (int, error) {
	c.f.reads.Add(1)
	return c.Conn.Read(p)
}

func (f *fanout) report(sum *summary, cfg config) {
	f.mu.Lock()
	defer f.mu.Unlock()
	el := time.Since(f.start).Seconds()
	n := float64(f.events.Load())
	sum.Extra["fanout.deliveriesPerSec"] = n / el
	sum.Extra["fanout.MBPerSec"] = float64(f.bytes.Load()) / el / 1e6
	sum.Extra["fanout.eventsPerRead"] = n / float64(max(f.reads.Load(), 1))
	sum.Extra["fanout.fragmentsPerEvent"] = 1 + float64(f.fragments.Load())/max(n, 1)
	if cores, ok := sum.Server["cpuCores"]; ok && n > 0 {
		sum.Extra["fanout.cpuUsPerDelivery"] = cores * el * 1e6 / n
	}
	slices.Sort(f.lag)
	for _, p := range []struct {
		name string
		p    float64
	}{{"p50", 0.5}, {"p99", 0.99}, {"max", 1}} {
		sum.Extra["fanout.lagMs."+p.name] = pct(f.lag, p.p)
	}
	slices.Sort(f.perConn)
	if k := len(f.perConn); k > 0 {
		sum.Extra["fanout.eventsPerConsumer.min"], sum.Extra["fanout.eventsPerConsumer.max"] = f.perConn[0], f.perConn[k-1]
	}
	if f.fromStart {
		slices.Sort(f.replays)
		slices.Sort(f.replayed)
		sum.Extra["replay.done"] = len(f.replays)
		if k := len(f.replays); k > 0 {
			sum.Extra["replay.s.min"], sum.Extra["replay.s.max"] = f.replays[0].Seconds(), f.replays[k-1].Seconds()
			sum.Extra["replay.events"] = f.replayed[0]
			sum.Extra["replay.eventsPerSec"] = float64(f.replayed[0]) * float64(k) / f.replays[k-1].Seconds()
		}
	}
	if len(f.lost) > 0 {
		sum.Extra["fanout.lostConsumers"] = f.lost
	}
}
