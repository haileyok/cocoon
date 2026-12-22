package password

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// enterAs queues a request, and appends its client to order once it is its turn.
func enterAs(q *Queue, ctx context.Context, client string, order *[]string) {
	go func() {
		if q.enter(ctx, client) == nil {
			*order = append(*order, client)
		}
	}()
	synctest.Wait()
}

func TestQueueTakesTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &Queue{started: true, free: 1}
		var order []string
		enterAs(q, t.Context(), "a", &order)
		for range 4 {
			enterAs(q, t.Context(), "a", &order)
		}
		enterAs(q, t.Context(), "b", &order)
		enterAs(q, t.Context(), "c", &order)
		enterAs(q, t.Context(), "b", &order)
		for range 8 {
			q.leave()
			synctest.Wait()
		}
		if want := []string{"a", "a", "b", "c", "a", "b", "a", "a"}; !slices.Equal(order, want) {
			t.Errorf("got %v, want %v", order, want)
		}
		if q.free != 1 || len(q.turns) != 0 || len(q.clients) != 0 {
			t.Errorf("in the end %d are free, and %d clients wait", q.free, len(q.turns))
		}
	})
}

// Whoever gives up while it waits costs nothing, and takes nobody's turn.
func TestQueueForgetsWhoGivesUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &Queue{started: true, free: 1}
		var order []string
		enterAs(q, t.Context(), "a", &order)
		gone, cancel := context.WithCancel(t.Context())
		enterAs(q, gone, "b", &order)
		enterAs(q, gone, "c", &order)
		enterAs(q, t.Context(), "c", &order)
		cancel()
		synctest.Wait()
		for range 2 {
			q.leave()
			synctest.Wait()
		}
		if want := []string{"a", "c"}; !slices.Equal(order, want) || q.hashed != 2 {
			t.Errorf("got %v and %d hashes, want %v", order, q.hashed, want)
		}
		if err := q.enter(gone, "b"); !errors.Is(err, context.Canceled) || q.free != 1 {
			t.Errorf("one that is gone already: %v, and %d are free", err, q.free)
		}
	})
}

// Some cores are kept free, unless there is only one.
func TestQueueLeavesCoresFree(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(0))
	for cores, want := range map[int]int{1: 1, 2: 1, 4: 3, 16: 12} {
		runtime.GOMAXPROCS(cores)
		var q Queue
		if err := q.enter(t.Context(), ""); err != nil || q.free != want-1 {
			t.Errorf("with %d cores %d at a time, want %d (%v)", cores, q.free+1, want, err)
		}
	}
}

func TestQueueHashesAndMatches(t *testing.T) {
	var q Queue
	stored, err := q.Hash(t.Context(), "a", "secret")
	if err != nil {
		t.Fatal(err)
	}
	for pw, want := range map[string]bool{"secret": true, "Secret": false} {
		if got, err := q.Matches(t.Context(), "a", stored, pw); err != nil || got != want {
			t.Errorf("%s: %v, %v", pw, got, err)
		}
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := q.Matches(gone, "a", stored, "secret"); got || !errors.Is(err, context.Canceled) {
		t.Errorf("a request that is gone: %v, %v", got, err)
	}
	if hash, err := q.Hash(gone, "a", "secret"); hash != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("a request that is gone: %q, %v", hash, err)
	}
}

// Never more at a time than allowed, whoever comes and goes, and none is lost.
func TestQueueUnderLoad(t *testing.T) {
	const limit = 3
	q := &Queue{started: true, free: limit}
	var mu sync.Mutex
	inside, most := 0, 0
	var all sync.WaitGroup
	for i := range 300 {
		all.Go(func() {
			random := rand.New(rand.NewPCG(uint64(i), 1))
			for range 20 {
				ctx, cancel := context.WithTimeout(t.Context(), time.Duration(random.IntN(3000))*time.Microsecond)
				if q.enter(ctx, fmt.Sprint(i%7)) == nil {
					mu.Lock()
					inside++
					most = max(most, inside)
					mu.Unlock()
					time.Sleep(time.Duration(random.IntN(20)) * time.Microsecond)
					mu.Lock()
					inside--
					mu.Unlock()
					q.leave()
				}
				cancel()
			}
		})
	}
	all.Wait()
	if most != limit || q.free != limit || len(q.turns) != 0 || len(q.clients) != 0 {
		t.Errorf("%d at a time, want %d; in the end %d are free and %d clients wait", most, limit, q.free, len(q.turns))
	}
}
