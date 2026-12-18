package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRequestsCutOffByTheEndKeepTheirWait(t *testing.T) {
	lg := &loadgen{stats: newStats()}
	ctx, cancel := context.WithCancel(context.Background())
	lg.timed(ctx, "op", func() (int64, error) { return 1, nil })
	lg.timed(ctx, "op", func() (int64, error) {
		time.Sleep(30 * time.Millisecond)
		cancel()
		return 0, errors.New("context canceled")
	})
	sum := lg.stats.summary(config{}, time.Second)
	if sum.TotalOK != 1 || sum.TotalErrors != 0 {
		t.Errorf("%d ok and %d errors, want 1 and 0", sum.TotalOK, sum.TotalErrors)
	}
	if sum.CutOff != 1 || sum.CutOffMaxMs < 30 {
		t.Errorf("%d cut off after at most %.1f ms, want 1 after 30 ms or more", sum.CutOff, sum.CutOffMaxMs)
	}
}
