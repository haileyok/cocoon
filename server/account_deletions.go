package server

import (
	"context"
	"sync"
)

// accountDeletions removes what deleted accounts left, for one account after the other.
// That goes on without the request that deleted the account, until the server stops. The
// next start goes on with it. The zero value is ready.
type accountDeletions struct {
	turn keyedLocks // has one key, ""

	mu     sync.Mutex
	ctx    context.Context // ends when the server stops
	cancel context.CancelFunc
	going  sync.WaitGroup
}

// begin returns a context for work that ends when the server stops, and a function to call
// at its end. Once the server is stopping, ok is false.
func (d *accountDeletions) begin() (ctx context.Context, end func(), ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	if d.ctx.Err() != nil {
		return nil, nil, false
	}
	d.going.Add(1)
	return d.ctx, d.going.Done, true
}

func (d *accountDeletions) init() {
	if d.ctx == nil {
		d.ctx, d.cancel = context.WithCancel(context.Background())
	}
}

// stop ends the work that is going on, and lets no other begin.
func (d *accountDeletions) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	d.cancel()
}

// wait returns once the work has ended, after stop.
func (d *accountDeletions) wait() { d.going.Wait() }
