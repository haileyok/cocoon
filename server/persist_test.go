package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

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

// The retention sweep selects by created_at, so it needs an index, and it
// deletes in bounded batches so a large backlog does not hold the SQLite
// write lock for the whole sweep. The newest event is still kept.
func TestPruneExpiredIsIndexedAndBatched(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	gdb := s.db.Client()

	p, err := NewDbPersister(gdb, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !gdb.Migrator().HasIndex(&models.EventRecord{}, "CreatedAt") {
		t.Fatal("event_records.created_at has no index")
	}

	const events = 25
	for range events {
		evt := &firehose.Event{RepoAccount: &comatproto.SyncSubscribeRepos_Account{
			DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Active: true, Time: time.Now().Format(time.RFC3339),
		}}
		if err := p.Persist(ctx, evt); err != nil {
			t.Fatal(err)
		}
	}
	if err := gdb.Model(&models.EventRecord{}).Where("1 = 1").Update("created_at", time.Now().Add(-2*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}

	old := pruneBatchSize
	pruneBatchSize = 10
	t.Cleanup(func() { pruneBatchSize = old })

	// Record the rows each event_records delete statement removes.
	var deletes []int64
	record := func(tx *gorm.DB) {
		sql := tx.Statement.SQL.String()
		if strings.Contains(sql, "DELETE FROM") && strings.Contains(sql, "event_records") {
			deletes = append(deletes, tx.Statement.RowsAffected)
		}
	}
	if err := watched(gdb).Callback().Raw().After("gorm:raw").Register("test:prune-raw", record); err != nil {
		t.Fatal(err)
	}
	if err := watched(gdb).Callback().Delete().After("gorm:delete").Register("test:prune-delete", record); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = watched(gdb).Callback().Raw().Remove("test:prune-raw")
		_ = watched(gdb).Callback().Delete().Remove("test:prune-delete")
	})

	if err := p.pruneExpired(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}

	var total int64
	for _, n := range deletes {
		if n > int64(pruneBatchSize) {
			t.Fatalf("one delete removed %d rows, want at most %d (deletes: %v)", n, pruneBatchSize, deletes)
		}
		total += n
	}
	if total != events-1 || len(deletes) < 3 {
		t.Fatalf("deletes = %v, want %d rows removed in batches of at most %d", deletes, events-1, pruneBatchSize)
	}
	var seqs []int64
	if err := gdb.Raw("SELECT seq FROM event_records").Scan(&seqs).Error; err != nil {
		t.Fatal(err)
	}
	if len(seqs) != 1 || seqs[0] != p.Seq {
		t.Fatalf("retained seqs = %v, want only the newest %d", seqs, p.Seq)
	}
}

// The prune batch must walk the created_at index and stop at the cutoff.
// Ordering the batch by seq made SQLite walk the primary key and filter every
// retained row instead, so the hourly no-op batch scanned the whole table.
func TestPruneBatchUsesCreatedAtIndex(t *testing.T) {
	s := newTestServer(t)
	gdb := s.db.Client()
	if _, err := NewDbPersister(gdb, time.Hour); err != nil {
		t.Fatal(err)
	}

	var plan []struct {
		ID      int
		Parent  int
		Notused int
		Detail  string
	}
	if err := gdb.Raw("EXPLAIN QUERY PLAN "+pruneBatchSQL, time.Now(), pruneBatchSize).Scan(&plan).Error; err != nil {
		t.Fatal(err)
	}
	var details []string
	for _, row := range plan {
		details = append(details, row.Detail)
	}
	joined := strings.Join(details, "\n")
	t.Logf("plan:\n%s", joined)
	if !strings.Contains(joined, "idx_event_records_created_at") {
		t.Fatal("prune batch does not use the created_at index (plan above)")
	}
}

// Storing an event looks at the newest one, and must not read others for it.
func TestInsertEventPlan(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		mdb := signupDBs(t, backend)()
		if err := mdb.gdb.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
			INSERT INTO event_records (seq, created_at, did, type, data) SELECT i, ?, 'did:plc:x', 'identity', ? FROM n`, time.Now(), []byte("x")).Error; err != nil {
			t.Fatal(err)
		}
		var plan []string
		if backend == "sqlite" {
			var steps []struct{ Detail string }
			if err := mdb.gdb.Raw("EXPLAIN QUERY PLAN "+insertEventSQL, 5001, time.Now(), "did:plc:x", "identity", []byte("x"), 5001).Scan(&steps).Error; err != nil {
				t.Fatal(err)
			}
			for _, step := range steps {
				plan = append(plan, step.Detail)
			}
		} else {
			// The plan for any arguments, which Postgres soon keeps for a
			// statement that runs often.
			numbered := insertEventSQL
			for i := 1; strings.Contains(numbered, "?"); i++ {
				numbered = strings.Replace(numbered, "?", fmt.Sprintf("$%d", i), 1)
			}
			if err := mdb.gdb.Transaction(func(tx *gorm.DB) error {
				return errors.Join(
					tx.Exec("SET LOCAL plan_cache_mode = force_generic_plan").Error,
					tx.Exec("PREPARE insert_event AS "+numbered).Error,
					tx.Raw("EXPLAIN EXECUTE insert_event (5001, now(), 'did:plc:x', 'identity', 'x', 5001)").Scan(&plan).Error,
					tx.Exec("DEALLOCATE insert_event").Error,
				)
			}); err != nil {
				t.Fatal(err)
			}
		}
		got := strings.Join(plan, "\n")
		want := map[string]string{"sqlite": "SEARCH event_records", "postgres": "Index Only Scan Backward"}[backend]
		if !strings.Contains(got, want) || strings.Contains(got, "SCAN event_records") || strings.Contains(got, "Seq Scan") {
			t.Errorf("plan:\n%s", got)
		}
	})
}
