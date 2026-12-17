package server

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"gorm.io/gorm"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
)

type DbPersister struct {
	Db *gorm.DB

	Lk  sync.Mutex
	Seq int64
	// inDoubt is set once a COMMIT fails: its events may be stored all the
	// same. Events after sentSeq are then broadcast from the store.
	inDoubt bool
	sentSeq int64

	Broadcast func(*firehose.Event)
	// AfterPersist, when set, runs once after each stored batch of events
	// has been broadcast: events stored together are one update.
	AfterPersist func()

	// how long do we actually want to keep these things around
	Retention time.Duration
}

func NewDbPersister(db *gorm.DB, retention time.Duration) (*DbPersister, error) {
	if err := db.AutoMigrate(&models.EventRecord{}, &models.EventLogStart{}); err != nil {
		return nil, fmt.Errorf("failed to migrate EventRecord: %w", err)
	}

	if retention == 0 {
		retention = 72 * time.Hour
	}

	p := &DbPersister{
		Db:        db,
		Retention: retention,
	}

	// Resume from the newest event; pruneExpired never deletes it, so the
	// table is only empty on a fresh database. Then a relay may still hold a
	// cursor from some earlier store, so start from a high value: the current
	// unix timestamp.
	var lastEvent models.EventRecord
	if err := db.Order("seq desc").Limit(1).First(&lastEvent).Error; err != nil {
		if err != gorm.ErrRecordNotFound {
			return nil, fmt.Errorf("failed to get last event seq: %w", err)
		}
		p.Seq = time.Now().Unix()
		if err := db.Save(&models.EventLogStart{ID: 1, Seq: p.Seq + 1}).Error; err != nil {
			return nil, fmt.Errorf("recording the first event seq: %w", err)
		}
	} else {
		p.Seq = lastEvent.Seq
	}

	go p.cleanupRoutine()

	return p, nil
}

func (p *DbPersister) SetEventBroadcaster(brc func(*firehose.Event)) {
	p.Broadcast = brc
}

func (p *DbPersister) Persist(ctx context.Context, e *firehose.Event) error {
	return p.persistWith(ctx, func(*db.DB) error { return nil }, e)
}

// persistWith runs write and stores events, in order, in one transaction.
func (p *DbPersister) persistWith(ctx context.Context, write func(*db.DB) error, events ...*firehose.Event) error {
	return p.persistEvents(ctx, func(tx *db.DB) ([]*firehose.Event, error) { return events, write(tx) })
}

// persistEvents runs write and stores the events it returns, in order, in one
// transaction. Take the sequence lock before database write locks, and retain
// it through commit and broadcast so other event writers cannot publish out
// of order.
func (p *DbPersister) persistEvents(ctx context.Context, write func(*db.DB) ([]*firehose.Event, error)) error {
	p.Lk.Lock()
	defer p.Lk.Unlock()

	before := p.Seq
	var events []*firehose.Event
	committing := false
	if err := db.NewDB(p.Db).Transaction(ctx, func(tx *db.DB) error {
		var err error
		if events, err = write(tx); err != nil {
			return err
		}
		for _, e := range events {
			if err := p.insertEvent(ctx, tx, e); err != nil {
				return err
			}
		}
		committing = true
		return nil
	}); err != nil {
		if committing && len(events) > 0 {
			if !p.inDoubt {
				p.inDoubt, p.sentSeq = true, before
			}
			p.broadcastStored(ctx)
		}
		return err
	}
	if p.inDoubt {
		p.broadcastStored(ctx)
	} else if p.Broadcast != nil {
		for _, e := range events {
			p.Broadcast(e)
		}
	}
	if p.AfterPersist != nil {
		p.AfterPersist()
	}
	return nil
}

// broadcastStored broadcasts the stored events after sentSeq. A failure leaves
// them to the next call. After a failed COMMIT it stays in doubt until a later
// transaction has committed, since the database may still be applying it. The
// caller holds the sequence lock.
func (p *DbPersister) broadcastStored(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := p.Playback(ctx, p.sentSeq, func(e *firehose.Event) error {
		if p.Broadcast != nil {
			p.Broadcast(e)
		}
		p.sentSeq = e.Sequence()
		return nil
	}); err != nil {
		slog.Default().Error("reading events back after a failed COMMIT", "err", err)
		return
	}
	// The newest event assigned was seen: nothing is outstanding.
	p.inDoubt = p.sentSeq < p.Seq
}

func (p *DbPersister) insertEvent(ctx context.Context, tx *db.DB, e *firehose.Event) error {
	p.Seq++
	seq := p.Seq

	if !e.SetSeq(seq) {
		return fmt.Errorf("unknown event type")
	}

	evtType, did, data, err := e.MarshalStored()
	if err != nil {
		return fmt.Errorf("failed to serialize event: %w", err)
	}

	rec := &models.EventRecord{
		Seq:       seq,
		CreatedAt: time.Now(),
		Did:       did,
		Type:      evtType,
		Data:      data,
	}

	if err := tx.Create(ctx, rec, nil).Error; err != nil {
		return fmt.Errorf("failed to persist event: %w", err)
	}

	return nil
}

func (p *DbPersister) Playback(ctx context.Context, since int64, cb func(*firehose.Event) error) error {
	const pageSize = 500

	cursor := since
	for {
		var records []models.EventRecord
		if err := p.Db.WithContext(ctx).
			Where("seq > ?", cursor).
			Order("seq asc").
			Limit(pageSize).
			Find(&records).Error; err != nil {
			return fmt.Errorf("failed to query events: %w", err)
		}

		if len(records) == 0 {
			return nil
		}

		for _, rec := range records {
			evt, err := firehose.UnmarshalStored(rec.Type, rec.Data)
			if err != nil {
				return fmt.Errorf("failed to deserialize event %d: %w", rec.Seq, err)
			}

			if err := cb(evt); err != nil {
				return err
			}

			cursor = rec.Seq
		}

		if len(records) < pageSize {
			return nil
		}
	}
}

// EventSeqRange reports the oldest and newest seq this host still retains.
//
// The pair describes the only range that can be served: pruning removes whole
// seqs from the bottom, so a cursor below the oldest retained seq names events
// that no longer exist. ok is false when the store holds no events at all,
// which is not the same as an empty range.
func (p *DbPersister) EventSeqRange(ctx context.Context) (oldest, newest int64, ok bool, err error) {
	var row struct {
		Oldest sql.NullInt64
		Newest sql.NullInt64
	}

	// One subquery each: either end of the primary key is a single step, but
	// SQLite reads the whole table for both in one SELECT. Both are NULL if the
	// table is empty, hence the nullable scan.
	if err := p.Db.WithContext(ctx).Raw(`SELECT (SELECT MIN(seq) FROM event_records) AS oldest,
		(SELECT MAX(seq) FROM event_records) AS newest`).Scan(&row).Error; err != nil {
		return 0, 0, false, fmt.Errorf("querying retained event seq range: %w", err)
	}

	if !row.Oldest.Valid || !row.Newest.Valid {
		return 0, 0, false, nil
	}

	return row.Oldest.Int64, row.Newest.Int64, true, nil
}

// holdsFirstEvent reports whether no event before oldest, the oldest stored one,
// was ever here.
func (p *DbPersister) holdsFirstEvent(ctx context.Context, oldest int64) (bool, error) {
	var first []int64
	err := p.Db.WithContext(ctx).Raw("SELECT seq FROM event_log_starts").Scan(&first).Error
	return len(first) > 0 && oldest <= first[0], err
}

func (p *DbPersister) cleanupRoutine() {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()

	for range ticker.C {
		_ = p.pruneExpired(context.Background(), time.Now())
	}
}

// pruneExpired deletes events older than the retention period, except the
// newest event, which is kept however old it is.
//
// NewDbPersister resumes numbering from the highest seq in event_records, so
// that row is the persisted high-water mark. Pruning it after an idle spell
// longer than the retention would leave the table empty, and the next start
// would fall back to a timestamp seed that can be below seqs already handed
// to relays, which then see the stream go backwards.
//
// It deletes in batches of pruneBatchSize, each its own statement, so a large
// backlog does not hold the database write lock for the whole sweep and event
// writers can interleave between batches.
func (p *DbPersister) pruneExpired(ctx context.Context, now time.Time) error {
	cutoff := now.Add(-p.Retention)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		res := p.Db.WithContext(ctx).Exec(pruneBatchSQL, cutoff, pruneBatchSize)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected < int64(pruneBatchSize) {
			return nil
		}
	}
}

// pruneBatchSQL deletes one batch of expired events, never the newest. The
// batch is chosen in created_at order so the planner walks the created_at
// index and stops at the cutoff; ordering by seq made it walk the primary key
// and filter every retained row, under the write lock, on every sweep.
const pruneBatchSQL = "DELETE FROM event_records WHERE seq IN (" +
	"SELECT seq FROM event_records WHERE created_at < ? AND seq < (SELECT MAX(seq) FROM event_records) " +
	"ORDER BY created_at LIMIT ?)"

// pruneBatchSize is how many events one retention delete removes at most.
// A variable so tests can make it small.
var pruneBatchSize = 1000
