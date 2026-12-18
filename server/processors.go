package server

import (
	"context"
	"os"
	"runtime"
	"time"
)

// processors gives Go two processors where it would take only one, which it does on a
// machine with one core. SQLite is C, and while it waits for the disk Go doesn't notice at
// once that the processor which called it could do something else: with only one the server
// stood still during every sync. No request was answered meanwhile, and no write could join
// the group that the next sync is for.
type processors struct{ ours bool }

// adjust does nothing if GOMAXPROCS is set. Go follows the machine and its limits only as
// long as nobody sets the number, so adjust asks it each time what it would take now.
func (p *processors) adjust() {
	if os.Getenv("GOMAXPROCS") != "" {
		return
	}
	if p.ours {
		runtime.SetDefaultGOMAXPROCS()
	}
	if p.ours = runtime.GOMAXPROCS(0) == 1; p.ours {
		runtime.GOMAXPROCS(2)
	}
}

func (p *processors) keepAdjusted(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			p.adjust()
		}
	}
}
