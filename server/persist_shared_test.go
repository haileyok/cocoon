package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/db"
)

// newSharedTest is newGroupTest where the numbers from 100 on are shared writes. runs notes
// what ran in each transaction, in order.
func newSharedTest(t *testing.T) (g *groupTest, write func(n int) func(context.Context, *db.DB) error, runs func() []string) {
	g = newGroupTest(t)
	g.shared = func(n int) bool { return n >= 100 }
	var all []string
	write = func(n int) func(context.Context, *db.DB) error {
		return func(ctx context.Context, tx *db.DB) error {
			for len(all) < g.begun {
				all = append(all, "")
			}
			all[g.begun-1] = strings.TrimSpace(fmt.Sprint(all[g.begun-1], " ", n))
			return g.insert(n)(ctx, tx)
		}
	}
	return g, write, func() []string { return all }
}

// Commits go first, but for every fourth place. The one before them all is 0.
func TestSharedWritesInCommitGroups(t *testing.T) {
	for name, c := range map[string]struct {
		commits int // in a group at most
		waiting []int
		want    []string
	}{
		"few":            {100, []int{100, 1, 101, 2}, []string{"1 2 100 101"}},
		"many of them":   {8, []int{100, 101, 102, 103, 104, 1, 2, 3, 4, 5, 6, 7, 8}, []string{"1 2 100 3 4 5 101", "6 7 8 102 103", "104"}},
		"none but them":  {8, []int{100, 101, 102, 103, 104}, []string{"100 101", "102 103", "104"}},
		"commits enough": {4, []int{1, 2, 3, 4, 5, 6, 100}, []string{"1 2 100", "3 4 5 6"}},
	} {
		t.Run(name, func(t *testing.T) {
			g, write, runs := newSharedTest(t)
			groupCommits = c.commits
			if err := errors.Join(g.store(c.waiting, write, g.context)()...); err != nil {
				t.Error(err)
			}
			if !slices.Equal(runs(), c.want) {
				t.Errorf("stored %q, want %q", runs(), c.want)
			}
			calls := 0
			for i, group := range c.want {
				for _, n := range strings.Fields(group) {
					if i == 0 || len(n) < 3 { // the first has 0
						calls++
						break
					}
				}
			}
			if g.calls != calls {
				t.Errorf("%d calls of AfterPersist, want %d: only those with an event ask for a crawl", g.calls, calls)
			}
			g.check(append(slices.DeleteFunc(slices.Insert(slices.Clone(c.waiting), 0, 0), func(n int) bool { return n >= 100 }), slices.DeleteFunc(slices.Clone(c.waiting), func(n int) bool { return n < 100 })...)...)
		})
	}
}

// Commits that go alone leave no place for them. They aren't kept waiting by those that
// came later.
func TestSharedWritesBesideCommitsThatGoAlone(t *testing.T) {
	g, write, runs := newSharedTest(t)
	g.p.queue.alone = map[string]time.Time{}
	for n := range 6 {
		g.p.queue.alone[fmt.Sprint(n)] = time.Now()
	}
	if err := errors.Join(g.store([]int{1, 100, 2, 101, 3, 4, 102}, write, g.context)()...); err != nil {
		t.Error(err)
	}
	if want := []string{"", "1", "100", "2", "101", "3", "4", "102"}; !slices.Equal(runs(), want) {
		t.Errorf("stored %q, want %q", runs(), want)
	}
	g.check(0, 1, 2, 3, 4, 100, 101, 102)
}

// They get a quarter of a group's bytes, too. The others' room stays free.
func TestSharedWritesOfManyBytes(t *testing.T) {
	g, write, runs := newSharedTest(t)
	groupBytes = 1600 // 16 of them, and 4 that are shared
	if err := errors.Join(g.store(append(upTo(8), 100, 101, 102, 103, 104), write, g.context)()...); err != nil {
		t.Error(err)
	}
	if want := []string{"1 2 100 3 4 5 101 6 7 8 102 103", "104"}; !slices.Equal(runs(), want) {
		t.Errorf("stored %q, want %q", runs(), want)
	}
	groupBytes = 200 // none fits in a quarter, so each goes alone
	if err := g.p.storeShared(t.Context(), 100, write(105)); err != nil {
		t.Error(err)
	}
	g.check(append(slices.Insert(upTo(8), 0, 0), 100, 101, 102, 103, 104, 105)...)
}

// One with more than their quarter of a group's bytes never joins one, and those behind
// it wait. It is the first of the next group, although there are commits.
func TestLargeSharedWriteDoesntBlock(t *testing.T) {
	g, write, runs := newSharedTest(t)
	groupBytes = 1600
	waiting := append(append(upTo(4), 200, 100, 101), 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18)
	if err := errors.Join(g.store(waiting, write, g.context)()...); err != nil {
		t.Error(err)
	}
	if want := []string{"1 2 3 4 5 6 7 8 9 10 11 12 13 14 15", "200 16 17 18", "100 101"}; !slices.Equal(runs(), want) {
		t.Errorf("stored %q, want %q", runs(), want)
	}
	g.check(append(slices.Insert(upTo(18), 0, 0), 200, 100, 101)...)
}

// If no transaction can begin, they hear it when the commits do.
func TestSharedWritesWithoutTransaction(t *testing.T) {
	g, write, _ := newSharedTest(t)
	finish := g.store([]int{1, 2, 3, 100, 101}, write, g.context)
	groupCommits = 3 // 0 to 2, then 3 begins another one
	g.mu.Lock()
	g.begin = db.ErrWriteWait
	g.mu.Unlock()
	for i, err := range finish() {
		if (i >= 2) != errors.Is(err, db.ErrWriteWait) {
			t.Errorf("write %d: %v", i, err)
		}
	}
	if g.begun != 2 {
		t.Errorf("tried to begin %d transactions", g.begun)
	}
	g.begin = nil
	g.check(0, 1, 2)
}

// One that fails leaves the commits beside it, and the others like it, where they are,
// and their numbers follow the one before.
func TestSharedWriteFailsAlone(t *testing.T) {
	g, write, _ := newSharedTest(t)
	if err := g.storeOne(t.Context(), 7, g.insert(7)); err != nil {
		t.Fatal(err)
	}
	failing := func(n int) func(context.Context, *db.DB) error {
		return func(ctx context.Context, tx *db.DB) error {
			err := write(n)(ctx, tx)
			if n == 100 {
				_, err = tx.Do(ctx, "INSERT INTO g VALUES (1000)")
			}
			return err
		}
	}
	for i, err := range g.store([]int{1, 2, 3, 100, 101, 4}, failing, g.context)() {
		if bad := i == 3; bad != (err != nil && strings.Contains(err.Error(), "CHECK constraint failed")) || !bad && err != nil {
			t.Errorf("write %d: %v", i, err)
		}
	}
	if n := len(g.p.queue.alone); n != 0 {
		t.Errorf("%d accounts go alone", n)
	}
	g.check(7, 0, 1, 2, 3, 4, 101)
}

// Shared writes may build on each other, as two of one session do. If they run again
// because a commit failed, the second finds what the first has stored then.
func TestSharedWritesBuildOnEachOther(t *testing.T) {
	waiting := []int{1, 2, 3, 4, 5, 6, 100, 101} // they run in the order 0 1 2 100 3 4 5 101 6
	for name, c := range map[string]struct {
		fails func(n, run int) bool
		runs  [2]int
		lost  []int
	}{
		"a commit after both fails":   {func(n, _ int) bool { return n == 6 }, [2]int{2, 2}, []int{6}},
		"a commit between them fails": {func(n, _ int) bool { return n == 4 }, [2]int{2, 1}, []int{4}},
		// Then the others run a third time, each alone.
		"then the first of them does": {func(n, run int) bool { return n == 6 || n == 100 && run == 2 }, [2]int{2, 2}, []int{6, 100}},
	} {
		t.Run(name, func(t *testing.T) {
			g, _, _ := newSharedTest(t)
			var found [2]bool
			runs := map[int]int{}
			errs := g.store(waiting, func(n int) func(context.Context, *db.DB) error {
				return func(ctx context.Context, tx *db.DB) error {
					runs[n]++
					if n >= 100 {
						stored, err := tx.Do(ctx, "INSERT INTO g VALUES (500) ON CONFLICT DO NOTHING")
						if err != nil {
							return err
						}
						found[n-100] = stored == 0
					}
					if err := g.insert(n)(ctx, tx); err != nil {
						return err
					}
					if c.fails(n, runs[n]) {
						return errors.New("bad")
					}
					return nil
				}
			}, g.context)()
			want := []int{0, 500} // 500 counts as one that is shared
			for i, n := range waiting {
				if lost := slices.Contains(c.lost, n); lost != (errs[i] != nil) {
					t.Errorf("%d: %v", n, errs[i])
				} else if !lost {
					want = append(want, n)
				}
			}
			slices.SortFunc(want, func(a, b int) int { return a - b })
			if first := !slices.Contains(c.lost, 100); found[1] != first || found[0] {
				t.Errorf("found the row of the other one: %v", found)
			}
			if got := [2]int{runs[100], runs[101]}; got != c.runs {
				t.Errorf("they ran %v times, want %v", got, c.runs)
			}
			g.check(want...)
		})
	}
}
