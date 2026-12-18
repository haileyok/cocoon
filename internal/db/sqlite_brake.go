package db

import (
	"context"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// LongWALPages is the length of the WAL, in pages, from which writers may have to
// wait until it can start over. Imports wait earlier. What keeps a read open for long
// should end it earlier too: nothing that is newer can be copied before.
const LongWALPages = 55000

// diskShare is the part of the disk's speed that writers get once they are far ahead
// of it: from LongWALPages on, when they add a quarter of that during one checkpoint,
// and faster than it copies, or when the WAL is half as long again. So each checkpoint
// leaves less to the next, until the WAL starts over. Below that, one of the next few
// may well be short enough to let writers wait for it, and nobody had to wait before.
//
// More would make that take longer, and then more writers wait for it: as many as
// come while it lasts. With less, 32 writers who never pause wait longer for their
// turn. Measured and calculated for spinning disks.
const diskShare = 0.35

// longestBrake is how long a writer waits at most for what the one before it wrote. On a
// very slow disk that isn't enough, as what is stored at once can need several seconds.
// So it doubles each time writers have had to wait for as long as longerBrake. In the end
// the pauses are long enough for a checkpoint, and the WAL can start over.
const (
	longestBrake = time.Second
	longerBrake  = 10 * time.Second
)

// walBrake keeps writers from filling the WAL faster than the disk can empty it.
// KeepCheckpointed says how fast that is. A writer whose turn would come too
// early for it waits, and so do those behind it. Who writes less than the disk
// can take finds its time come already, however long the WAL is.
//
// Few pages take longer each than many, of which more are the same. So each
// checkpoint tells something about the next one, but not just by its speed.
type walBrake struct {
	long  atomic.Bool   // the WAL is
	on    atomic.Bool   // and writers may have to wait
	watch atomic.Bool   // either may get so before KeepCheckpointed looks again
	turns atomic.Int64  // writers since the last look
	held  atomic.Int64  // how long writers were held up since that was logged, in ns
	gate  chan struct{} // holds one while someone waits for its time

	mu      sync.Mutex
	off     bool // KeepCheckpointed has stopped, and writers don't wait for it
	total   int  // pages in the WAL at the last look
	looked  time.Time
	newest  pace // the checkpoint before, and what the one that runs now copies:
	copying int
	target  int // how much of the WAL is copied when it is done
	running bool
	began   time.Time // the last one, if none runs
	// The last writer let through, and what is to be copied before the next.
	last    time.Time
	owed    float64
	guessed float64   // the part of it that is not known yet
	perTurn float64   // pages a writer adds, roughly
	since   time.Time // writers may have to wait
}

// pace is how long copying so many pages took.
type pace struct {
	pages int
	took  time.Duration
}

// start is for when KeepCheckpointed starts, and stop for when it ends: with an error,
// as a rule. Then nobody empties the WAL, so waiting for it would only slow down writers.
func (b *walBrake) start() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.off = false
}

func (b *walBrake) stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.off = true
	b.long.Store(false)
	b.on.Store(false)
	b.watch.Store(false)
}

// wait returns when the disk is ready for another writer.
func (b *walBrake) wait(ctx context.Context) error {
	select {
	case b.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-b.gate }()
	start := time.Now()
	for waited := false; ; waited = true {
		d := b.next(time.Now())
		if d == 0 {
			if waited {
				b.held.Add(int64(time.Since(start)))
			}
			return nil
		}
		select {
		case <-time.After(min(d, 20*time.Millisecond)): // what it depends on changes
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// next lets a writer through, or tells how long it still has to wait.
func (b *walBrake) next(now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.on.Load() {
		return 0
	}
	due := now
	if speed := b.speed(now) * diskShare; !math.IsInf(speed, 1) && b.owed > 0 {
		longest := longestBrake << min(now.Sub(b.since)/longerBrake, 5)
		due = b.last.Add(min(time.Duration(min(b.owed/speed, 3600)*float64(time.Second)), longest))
	}
	if d := due.Sub(now); d > time.Millisecond { // a shorter one counts for the next
		return d
	} else if d < 0 {
		due = now
	}
	b.last, b.owed = due, b.perTurn
	b.guessed += b.perTurn
	return 0
}

// speed is how many pages a second the checkpoint copies that runs now, or the last
// one did, and +Inf if that isn't known. A tenth of the pages take about a quarter of
// the time, going by simulated spinning disks.
func (b *walBrake) speed(now time.Time) float64 {
	pages, took := float64(b.newest.pages), b.newest.took.Seconds()
	if b.running {
		runs := float64(max(b.copying, b.total-b.target)) // one that syncs older pages may copy few
		if pages > 0 {
			took *= math.Pow(runs/pages, 0.6)
		}
		pages, took = runs, max(took, now.Sub(b.began).Seconds())
	}
	if pages == 0 {
		return math.Inf(1)
	}
	return pages / took
}

// copies notes that a checkpoint begins.
func (b *walBrake) copies(total, copied int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.copying, b.target, b.running, b.began = total-copied, total, true, time.Now()
	b.watch.Store(true)
}

// copied notes how far it got, how many pages took how long, and if the disk has
// those now. If not, it took at least that long: perhaps SQLite synced, but something
// was written meanwhile. One that an open read kept from copying says nothing.
func (b *walBrake) copied(target, pages int, took time.Duration, synced bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.target, b.running = target, false
	b.watch.Store(b.long.Load())
	if pages <= 0 {
		return
	}
	if synced || took > b.takes(pages) {
		b.newest = pace{pages, took}
	}
}

// takes is how long copying so many pages is likely to take at most, an hour if
// nothing is known about the disk yet. Fewer than the last time take longer each: in
// the worst case seen, an eighth of them took half as long. It is for KeepCheckpointed,
// which needs no lock, as it alone changes newest.
func (b *walBrake) takes(pages int) time.Duration {
	if b.newest.pages == 0 {
		return time.Hour
	}
	part := float64(pages) / float64(b.newest.pages)
	if part < 1 {
		part = math.Cbrt(part)
	}
	return time.Duration(min(part*b.newest.took.Seconds(), 3600) * float64(time.Second))
}

// saw notes the length of the WAL.
func (b *walBrake) saw(total, limit int) {
	turns := b.turns.Swap(0)
	b.mu.Lock()
	defer b.mu.Unlock()
	if added := float64(total - b.total); added >= 0 { // it didn't start over
		b.owed += added - b.guessed
		if turns > 0 {
			b.perTurn += (added/float64(turns) - b.perTurn) / 8
		}
	}
	long, left := total >= limit && !b.off, total
	if b.target <= total {
		left -= b.target // else the WAL started over
	}
	now, was := time.Now(), b.on.Load()
	ahead := left >= limit/4 && float64(left) > b.speed(now)*now.Sub(b.began).Seconds()
	on := long && (was || ahead || total >= limit+limit/2)
	if b.guessed = 0; !on || !was {
		b.owed = 0 // nothing has to wait for what was added before
		b.since = now
	}
	b.total, b.looked = total, now
	b.long.Store(long)
	b.on.Store(on)
	b.watch.Store(long || b.running)
}

// stale tells one writer at a time to look again.
func (b *walBrake) stale() bool {
	if !b.watch.Load() {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if time.Since(b.looked) < 5*time.Millisecond {
		return false
	}
	b.looked = time.Now()
	return true
}
