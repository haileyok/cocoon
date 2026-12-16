package server

import (
	"context"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
)

// After an idle spell longer than the retention, pruning used to empty
// event_records, and the next start seeded seq from time.Now().Unix(). On a
// PDS that had issued more events than seconds had passed since its first
// seed, that is below seqs relays already hold. The newest event must survive
// pruning so a restart resumes above it.
func TestEventSeqSurvivesRetentionAndRestart(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	gdb := s.db.Client()

	p, err := NewDbPersister(gdb, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// A busy PDS: its seqs have run ahead of the wall clock.
	p.Seq = time.Now().Unix() + 1_000_000

	persist := func(p *DbPersister) int64 {
		t.Helper()
		evt := &firehose.Event{RepoAccount: &comatproto.SyncSubscribeRepos_Account{
			DID:    "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
			Active: true,
			Time:   time.Now().Format(time.RFC3339),
		}}
		if err := p.Persist(ctx, evt); err != nil {
			t.Fatal(err)
		}
		return p.Seq
	}
	var last int64
	for range 3 {
		last = persist(p)
	}

	// Every event is past the retention.
	if err := gdb.Model(&models.EventRecord{}).Where("1 = 1").Update("created_at", time.Now().Add(-2*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if err := p.pruneExpired(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}

	var seqs []int64
	if err := gdb.Raw("SELECT seq FROM event_records ORDER BY seq").Scan(&seqs).Error; err != nil {
		t.Fatal(err)
	}
	if len(seqs) != 1 || seqs[0] != last {
		t.Fatalf("after pruning, retained seqs = %v, want only the newest %d", seqs, last)
	}

	restarted, err := NewDbPersister(gdb, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.Seq != last {
		t.Fatalf("restart resumed at seq %d, want %d", restarted.Seq, last)
	}
	if next := persist(restarted); next != last+1 {
		t.Fatalf("first seq after restart = %d, want %d", next, last+1)
	}

	// Once a newer event exists, the old one is pruned normally.
	if err := restarted.pruneExpired(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	seqs = nil
	if err := gdb.Raw("SELECT seq FROM event_records ORDER BY seq").Scan(&seqs).Error; err != nil {
		t.Fatal(err)
	}
	if len(seqs) != 1 || seqs[0] != last+1 {
		t.Fatalf("after second prune, retained seqs = %v, want [%d]", seqs, last+1)
	}
}
