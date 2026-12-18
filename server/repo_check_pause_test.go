package server

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// The check pauses for as long as it worked if nobody else has used the disk for a
// while, and else, or if that isn't known, for much longer.
func TestCheckPauses(t *testing.T) {
	const s = time.Second
	busy := func(at time.Duration) int64 { return int64(at / (s / 2)) }
	idle := func(time.Duration) int64 { return 7 }
	for name, tc := range map[string]struct {
		disk    func(at time.Duration) int64 // what the process has read and written so far
		unknown bool
		work    []time.Duration
		want    []time.Duration
	}{
		"busy":               {busy, false, []time.Duration{s, 10 * time.Millisecond, 10 * s}, []time.Duration{9 * s, 90 * time.Millisecond, 60 * s}},
		"unknown":            {idle, true, []time.Duration{s, s, 10 * s}, []time.Duration{9 * s, 9 * s, 60 * s}},
		"idle":               {idle, false, []time.Duration{s, s, 10 * time.Millisecond, 10 * s, 90 * s}, []time.Duration{5 * s, s, 10 * time.Millisecond, 10 * s, 60 * s}},
		"idle, short work":   {idle, false, []time.Duration{s / 4, s / 4, s / 4, s / 4}, []time.Duration{9 * s / 4, 9 * s / 4, s / 2, s / 4}},
		"others come back":   {func(at time.Duration) int64 { return int64(max(0, at-8*s) / s) }, false, []time.Duration{s, s, s}, []time.Duration{5 * s, s, 9 * s}},
		"others use it once": {func(at time.Duration) int64 { return min(1, int64(at/(9*s+s/2))) }, false, []time.Duration{s, s, s, s}, []time.Duration{5 * s, s, 6 * s, s}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				began := time.Now()
				p := checkPauses{disk: func() (int64, bool) { return tc.disk(time.Since(began)), !tc.unknown }}
				for i, work := range tc.work {
					time.Sleep(work)
					start := time.Now()
					if err := p.after(t.Context(), work); err != nil {
						t.Fatal(err)
					}
					if got := time.Since(start); got != tc.want[i] {
						t.Errorf("pause %d, after %s of work: %s, want %s", i, work, got, tc.want[i])
					}
				}
			})
		})
	}
}

func TestCheckPauseEndsWithTheServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 1500*time.Millisecond)
		defer stop()
		p := checkPauses{disk: func() (int64, bool) { return 0, true }}
		start := time.Now()
		if err := p.after(ctx, time.Minute); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 1500*time.Millisecond {
			t.Errorf("got %v after %s", err, time.Since(start))
		}
	})
}

// With PostgreSQL another process reads the disk, so this one always looks idle.
func TestCheckKnowsTheDiskOnlyWithSQLite(t *testing.T) {
	was := processDiskIO
	processDiskIO = func() (int64, bool) { return 1, true }
	t.Cleanup(func() { processDiskIO = was })
	eachDatabase(t, func(t *testing.T, database string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		sqlite := s.db.Client().Name() == "sqlite"
		if _, known := s.newCheckPauses().disk(); known != sqlite {
			t.Errorf("%s: known is %t", database, known)
		}
	})
}
