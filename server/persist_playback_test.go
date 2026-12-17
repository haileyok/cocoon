package server

import (
	"context"
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
)

// storeSized empties the event log and stores one #commit for each size, its
// blocks that long. It returns their numbers, which have gaps.
func storeSized(t *testing.T, s *Server, sizes ...int) (seqs []int64) {
	t.Helper()
	if err := s.db.Exec(t.Context(), "DELETE FROM event_records", nil).Error; err != nil {
		t.Fatal(err)
	}
	seq := int64(1000)
	for i, size := range sizes {
		seq += 1 + int64(i%3)
		storeEvent(t, s, seq, size)
		seqs = append(seqs, seq)
	}
	return seqs
}

func storeEvent(t *testing.T, s *Server, seq int64, size int) {
	t.Helper()
	e := &firehose.Event{RepoCommit: &comatproto.SyncSubscribeRepos_Commit{
		Seq: seq, Repo: "did:plc:x", Rev: fmt.Sprint(seq), Time: "2026-01-01T00:00:00Z",
		Commit: lexLink(cbor.ComputeCID(cbor.CodecDagCBOR, []byte("a commit"))), Blocks: make([]byte, size),
	}}
	typ, did, data, err := e.MarshalStored()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Create(&models.EventRecord{Seq: seq, CreatedAt: time.Now(), Did: did, Type: typ, Data: data}).Error; err != nil {
		t.Fatal(err)
	}
}

// heapMB is what is in use after a collection.
func heapMB() float64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc) / (1 << 20)
}

// subscribeRepos needs no login, and an event can have 2 MB. So what a replay
// keeps in memory can't depend on how many events there are, or how large.
func TestReplayToAConsumerThatDoesNotReadHoldsLittle(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, _ *testAccount) {
		sizes := make([]int, 60)
		for i := range sizes {
			sizes[i] = 1 << 20
		}
		seqs := storeSized(t, s, sizes...)
		s.evtman = firehose.NewEventManager(s.evtpersister)
		before := heapMB()
		since := int64(0)
		evts, cancel, err := s.evtman.Subscribe(t.Context(), "test", nil, &since)
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		<-evts // it has begun
		time.Sleep(300 * time.Millisecond)
		// A page or an event larger than one, and a few events on their way,
		// each of them twice: parts of it point into what was read.
		if held := heapMB() - before; held > 16 {
			t.Errorf("a consumer that reads nothing holds %.0f MB of the %d MB stored", held, len(sizes))
		}
		for _, want := range seqs[1:] {
			if got := (<-evts).Sequence(); got != want {
				t.Fatalf("got event %d, want %d", got, want)
			}
		}
	})
}

// Every stored event comes once and in order, wherever the pages end.
func TestPlaybackPages(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, _ *testAccount) {
		rows, size := playbackRows, playbackBytes
		t.Cleanup(func() { playbackRows, playbackBytes = rows, size })
		playbackRows, playbackBytes = 5, 4000
		conn, err := s.db.Client().DB()
		if err != nil {
			t.Fatal(err)
		}
		play := func(since int64, each func(int64)) (got []int64) {
			t.Helper()
			if err := s.evtpersister.Playback(t.Context(), since, func(e *firehose.Event) error {
				// A consumer takes as long as it likes. Meanwhile a read that
				// is still open would keep SQLite's WAL from starting over.
				if n := conn.Stats().InUse; n != 0 {
					t.Errorf("%d connections in use while event %d is sent", n, e.Sequence())
				}
				if e.RepoCommit.Rev != fmt.Sprint(e.Sequence()) {
					t.Errorf("event %d has the data of %s", e.Sequence(), e.RepoCommit.Rev)
				}
				got = append(got, e.Sequence())
				each(e.Sequence())
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			return got
		}
		nothing := func(int64) {}

		r := rand.New(rand.NewPCG(1, 2))
		some := func(n int, size func() int) []int {
			sizes := make([]int, n)
			for i := range sizes {
				sizes[i] = size()
			}
			return sizes
		}
		for name, sizes := range map[string][]int{
			"none":                nil,
			"one":                 {10},
			"one over the limit":  {9000},
			"a full page":         some(5, func() int { return 10 }),
			"two full pages":      some(10, func() int { return 10 }),
			"all over the limit":  some(7, func() int { return 5000 }),
			"large ones last":     append(some(4, func() int { return 10 }), 9000, 9000),
			"a large one first":   append([]int{9000}, some(6, func() int { return 10 })...),
			"ending at the limit": some(8, func() int { return 1900 }),
			"mixed":               some(60, func() int { return []int{1, 100, 900, 2500, 3900, 4100, 12000}[r.IntN(7)] }),
		} {
			seqs := storeSized(t, s, sizes...)
			if got := play(0, nothing); !slices.Equal(got, seqs) {
				t.Errorf("%s: played %v, want %v", name, got, seqs)
			}
			for i, since := range seqs {
				if got := play(since, nothing); !slices.Equal(got, seqs[i+1:]) {
					t.Errorf("%s: played %v after %d, want %v", name, got, since, seqs[i+1:])
				}
			}
		}

		// Events are stored and expire while a replay is under way.
		seqs := storeSized(t, s, some(30, func() int { return 900 })...)
		last := seqs[len(seqs)-1]
		got := play(0, func(seq int64) {
			if seq != seqs[0] {
				return
			}
			if err := s.db.Exec(context.Background(), "DELETE FROM event_records WHERE seq > ? AND seq <= ?", nil, seqs[9], seqs[19]).Error; err != nil {
				t.Fatal(err)
			}
			storeEvent(t, s, last+50, 10)
		})
		if want := slices.Concat(seqs[:10], seqs[20:], []int64{last + 50}); !slices.Equal(got, want) {
			t.Errorf("after some expired and one came, played %v, want %v", got, want)
		}
	})
}
