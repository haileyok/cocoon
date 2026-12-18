package password

import (
	"context"
	"runtime"
	"slices"
	"sync"
)

// Queue hashes passwords for requests. One takes a core for some 50 ms, so when
// everybody signs in again after a restart, that alone would take every core for
// minutes, and all other requests would wait for seconds. So a quarter of the
// cores is kept free of it, and who comes when the others are busy has to wait.
//
// The clients take turns, with one password each. So one that sends many makes
// only itself wait for them all.
//
// The zero value is ready for use.
type Queue struct {
	mu      sync.Mutex
	started bool
	free    int
	hashed  int
	// turns are the clients with requests that wait, the next one first. clients
	// are the same by name.
	turns   []*clientTurn
	clients map[string]*clientTurn
}

// clientTurn is a client's waiting requests, the oldest first. Each is woken by
// closing its channel.
type clientTurn struct {
	client  string
	waiting []chan struct{}
}

// Hashed is how many passwords it has hashed or compared so far, for tests.
func (q *Queue) Hashed() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.hashed
}

// Hash is the function Hash, when it is client's turn. It fails if ctx ends first.
func (q *Queue) Hash(ctx context.Context, client, password string) (string, error) {
	if err := q.enter(ctx, client); err != nil {
		return "", err
	}
	defer q.leave()
	return Hash(password)
}

// Matches is the function Matches, when it is client's turn. It fails if ctx ends
// first.
func (q *Queue) Matches(ctx context.Context, client, stored, password string) (bool, error) {
	if err := q.enter(ctx, client); err != nil {
		return false, err
	}
	defer q.leave()
	return Matches(stored, password), nil
}

// enter waits for client's turn. Unless it fails, leave has to follow.
func (q *Queue) enter(ctx context.Context, client string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	q.mu.Lock()
	if !q.started {
		q.started, q.free = true, max(1, runtime.GOMAXPROCS(0)*3/4)
	}
	if q.free > 0 { // then nobody waits
		q.free--
		q.hashed++
		q.mu.Unlock()
		return nil
	}
	turn := make(chan struct{})
	t := q.clients[client]
	if t == nil {
		t = &clientTurn{client: client}
		q.turns = append(q.turns, t)
		if q.clients == nil {
			q.clients = make(map[string]*clientTurn)
		}
		q.clients[client] = t
	}
	t.waiting = append(t.waiting, turn)
	q.mu.Unlock()

	select {
	case <-turn:
		return nil
	case <-ctx.Done():
	}
	q.mu.Lock()
	at := slices.Index(t.waiting, turn)
	if at >= 0 {
		t.waiting = slices.Delete(t.waiting, at, at+1)
		if len(t.waiting) == 0 {
			delete(q.clients, client)
			at := slices.Index(q.turns, t)
			q.turns = slices.Delete(q.turns, at, at+1)
		}
	}
	q.mu.Unlock()
	if at < 0 { // it was its turn just now
		q.leave()
	}
	return ctx.Err()
}

// leave lets the next client in, which goes to the end if it has more.
func (q *Queue) leave() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.turns) == 0 {
		q.free++
		return
	}
	t := q.turns[0]
	q.turns[0] = nil
	q.turns = q.turns[1:]
	close(t.waiting[0])
	q.hashed++
	if t.waiting = slices.Delete(t.waiting, 0, 1); len(t.waiting) > 0 {
		q.turns = append(q.turns, t)
	} else {
		delete(q.clients, t.client)
	}
}
