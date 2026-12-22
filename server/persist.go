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
	"github.com/haileyok/cocoon/internal/yield"
	"github.com/haileyok/cocoon/models"
)

const eventCleanupInterval = time.Hour

type DbPersister struct {
	Db *gorm.DB

	// Lk guards the numbers below.
	Lk sync.Mutex
	// Seq is the newest event known to be stored, and sentSeq the newest that
	// was broadcast. More can be stored than this process knows of: another
	// process (cocoon create-agent) stores events too, and a COMMIT can take
	// effect and report an error. The next insert finds out, because events
	// are numbered without gaps: its number is taken.
	Seq, sentSeq int64

	queue groupQueue // of commits
	syncs bool       // each commit waits until the disk has it: SQLite with synchronous=FULL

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
	p.sentSeq = p.Seq

	if db.Name() == "sqlite" {
		var synchronous int
		if err := db.Raw("PRAGMA synchronous").Scan(&synchronous).Error; err != nil {
			return nil, fmt.Errorf("reading how SQLite syncs: %w", err)
		}
		p.syncs = synchronous >= 2
	}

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
	_, err := p.persistLocked(ctx, func(tx *db.DB) ([]*firehose.Event, error) {
		events, err := write(tx)
		if err != nil {
			return nil, err
		}
		for _, e := range events {
			if err := p.insertEvent(ctx, tx, e); err != nil {
				return nil, err
			}
		}
		return events, nil
	})
	return err
}

// persistLocked runs store in a transaction and broadcasts the events that it returns
// once they are committed. store has inserted them, in this order. The caller holds the
// sequence lock. If persistLocked fails, committing tells that the COMMIT did, which may
// have taken effect.
func (p *DbPersister) persistLocked(ctx context.Context, store func(*db.DB) ([]*firehose.Event, error)) (committing bool, err error) {
	before := p.Seq
	settled := false
	defer func() {
		// A number that is skipped would let an event of another process
		// that is not committed yet go unnoticed.
		if !settled {
			p.Seq = before
		}
	}()
	var events []*firehose.Event
	if err := db.NewDB(p.Db).Transaction(ctx, func(tx *db.DB) error {
		var err error
		if events, err = store(tx); err != nil {
			return err
		}
		committing = true
		return nil
	}); err != nil {
		p.Seq, settled = before, true // broadcastStored may raise it
		if committing && len(events) > 0 {
			p.broadcastStored(ctx)
		}
		return committing, err
	}
	settled = true
	if p.sentSeq != before || p.Seq != before+int64(len(events)) {
		// Events that were not sent come before these.
		p.broadcastStored(ctx)
		return committing, nil
	}
	for _, e := range events {
		// First, so that a panic costs the consumers this event and not those after
		// it, which the next call sends. It must not meet the same event again.
		p.sentSeq = e.Sequence()
		if p.Broadcast != nil {
			p.Broadcast(e)
		}
	}
	if p.AfterPersist != nil && len(events) > 0 {
		p.AfterPersist()
	}
	return committing, nil
}

// broadcastStored broadcasts the stored events after sentSeq. A failure leaves
// the rest to the next call. The caller holds the sequence lock.
func (p *DbPersister) broadcastStored(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	before := p.sentSeq
	if err := p.Playback(ctx, before, func(e *firehose.Event) error {
		p.sentSeq = e.Sequence() // first, as in persistLocked
		if p.Broadcast != nil {
			p.Broadcast(e)
		}
		return nil
	}); err != nil {
		slog.Default().Error("reading back the events to broadcast", "after", p.sentSeq, "err", err)
	}
	p.Seq = max(p.Seq, p.sentSeq)
	if p.sentSeq > before && p.AfterPersist != nil {
		p.AfterPersist()
	}
}

// otherEventsInterval is how often a server looks for events that another
// process has stored: as often as the reference PDS's sequencer, when idle.
const otherEventsInterval = time.Second

// broadcastOtherEvents broadcasts the events of other processes as they come.
// Without it they would wait for this server's next event.
func (p *DbPersister) broadcastOtherEvents(ctx context.Context) {
	ticker := time.NewTicker(otherEventsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := p.catchUp(ctx); err != nil && ctx.Err() == nil {
			slog.Default().Error("looking for the events of other processes", "err", err)
		}
	}
}

// catchUp broadcasts the stored events that were not sent, if there are any. It
// reads the newest number first. Once it has the lock, this process has sent
// its own events up to that number, so it goes on only for those of others.
func (p *DbPersister) catchUp(ctx context.Context) error {
	var newest int64
	if err := p.Db.WithContext(ctx).Raw("SELECT COALESCE(MAX(seq), 0) FROM event_records").Scan(&newest).Error; err != nil {
		return err
	}
	p.Lk.Lock()
	defer p.Lk.Unlock()
	if newest > p.sentSeq {
		p.broadcastStored(ctx)
	}
	return nil
}

// insertEventSQL stores an event unless its number, or a later one, is taken.
// A later one alone can be: old events are deleted, but never the newest.
// On Postgres a number can be taken by a transaction that hasn't ended yet.
// ON CONFLICT waits for it.
//
// Both databases read MAX(seq) with one step in the primary key. Postgres
// reads the whole table for NOT EXISTS (... seq >= ?): it guesses that a third
// of the events match.
const insertEventSQL = "INSERT INTO event_records (seq, created_at, did, type, data) " +
	"SELECT ?, ?, ?, ?, ? WHERE COALESCE((SELECT MAX(seq) FROM event_records), 0) < ? " +
	"ON CONFLICT (seq) DO NOTHING"

// insertEvent gives e the next number and stores it.
func (p *DbPersister) insertEvent(ctx context.Context, tx *db.DB, e *firehose.Event) error {
	for {
		p.Seq++
		if !e.SetSeq(p.Seq) {
			return fmt.Errorf("unknown event type")
		}
		evtType, did, data, err := e.MarshalStored()
		if err != nil {
			return fmt.Errorf("failed to serialize event: %w", err)
		}
		stored, err := tx.Do(ctx, insertEventSQL, p.Seq, time.Now(), did, evtType, data, p.Seq)
		if err != nil {
			return fmt.Errorf("failed to persist event: %w", err)
		}
		if stored > 0 {
			return nil
		}
		// Continue after what another process has stored.
		var newest int64
		if err := tx.Raw(ctx, "SELECT MAX(seq) FROM event_records", nil).Scan(&newest).Error; err != nil {
			return fmt.Errorf("looking up the newest event: %w", err)
		}
		if newest < p.Seq {
			return fmt.Errorf("event %d can't be stored, and the newest is %d", p.Seq, newest)
		}
		p.Seq = newest
	}
}

// What Playback has in memory at a time: so many events, and so many bytes of
// them or a single larger one. An event can have 2 MB, and subscribeRepos, which
// replays them, needs no login. Variables so tests can make them small.
var playbackRows, playbackBytes = 500, 1 << 20

// Playback calls cb with the stored events after since, in order. No read is
// open while cb runs, so it can take as long as it likes.
func (p *DbPersister) Playback(ctx context.Context, since int64, cb func(*firehose.Event) error) error {
	work := yield.Begin()
	defer work.End()
	for more := true; more; {
		var last int64
		var err error
		if last, more, err = p.playbackPage(ctx, since); err != nil {
			return fmt.Errorf("failed to query events: %w", err)
		}
		if last == since {
			return nil
		}
		records, err := p.events(ctx, since, last, &work)
		if err != nil {
			return fmt.Errorf("failed to query events: %w", err)
		}
		for i := range records {
			work.Often()
			rec := &records[i]
			evt, err := firehose.UnmarshalStored(rec.Type, rec.Data)
			if err != nil {
				return fmt.Errorf("failed to deserialize event %d: %w", rec.Seq, err)
			}
			rec.Data = nil // parts of evt point into it, so it goes when evt does
			if err := cb(evt); err != nil {
				return err
			}
		}
		// Not the last one read: what was there a moment ago may have expired.
		since = last
	}
	return nil
}

// playbackPage returns the number of the last event in the page that starts
// after since, and whether there are events after it. It asks for lengths only,
// which neither database reads the data for. Reading the events themselves and
// stopping at the limit would do on SQLite, but the driver for Postgres takes
// in all the rows of a query before it lets go of it.
func (p *DbPersister) playbackPage(ctx context.Context, since int64) (last int64, more bool, err error) {
	rows, err := p.Db.WithContext(ctx).Raw("SELECT seq, length(data) FROM event_records WHERE seq > ? ORDER BY seq LIMIT ?", since, playbackRows+1).Rows()
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	last = since
	for n, bytes := 0, 0; rows.Next(); n++ {
		var seq int64
		var size int
		if err := rows.Scan(&seq, &size); err != nil {
			return 0, false, err
		}
		if bytes += size; n > 0 && (n == playbackRows || bytes > playbackBytes) {
			return last, true, nil
		}
		last = seq
	}
	return last, false, rows.Err()
}

// ofDeletedAccount says whether an event of e is one from before its account was
// deleted. The deletion's transaction hides them all at once, and they are removed
// later.
const ofDeletedAccount = "EXISTS (SELECT 1 FROM account_deletions d WHERE d.did = e.did AND e.seq < d.events_before)"

// events reads the type and data of the events after since up to last, without
// those of deleted accounts.
func (p *DbPersister) events(ctx context.Context, since, last int64, work *yield.Work) (records []models.EventRecord, err error) {
	rows, err := p.Db.WithContext(ctx).Raw("SELECT seq, type, data FROM event_records e WHERE seq > ? AND seq <= ? AND NOT "+ofDeletedAccount+" ORDER BY seq", since, last).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var rec models.EventRecord
		if err := rows.Scan(&rec.Seq, &rec.Type, &rec.Data); err != nil {
			return nil, err
		}
		records = append(records, rec)
		work.Often()
	}
	return records, rows.Err()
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

// dropDidIndex drops the index by DID that older versions have on the events. It
// takes no time that others would notice: the pages of the index, which SQLite goes
// through with the write lock, are read before. An older version that runs again
// makes a new one.
func (p *DbPersister) dropDidIndex(ctx context.Context) error {
	const name = "idx_event_records_did"
	conn := p.Db.WithContext(ctx)
	if !conn.Migrator().HasIndex(&models.EventRecord{}, name) {
		return nil
	}
	if conn.Name() == "postgres" {
		return conn.Exec("DROP INDEX CONCURRENTLY IF EXISTS " + name).Error
	}
	start := time.Now()
	var events int64
	if err := conn.Raw("SELECT COUNT(*) FROM event_records INDEXED BY " + name).Scan(&events).Error; err != nil {
		return err
	}
	read := time.Now()
	if err := conn.Exec("DROP INDEX IF EXISTS " + name).Error; err != nil {
		return err
	}
	slog.Default().Info("dropped the index of events by DID", "events", events, "reading", read.Sub(start).Round(time.Millisecond).String(), "dropping", time.Since(read).Round(time.Millisecond).String())
	return nil
}

// cleanupRoutine prunes old events every hour, until ctx ends.
func (p *DbPersister) cleanupRoutine(ctx context.Context) {
	ticker := time.NewTicker(eventCleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			_ = p.pruneExpired(ctx, time.Now())
		case <-ctx.Done():
			return
		}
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
// It deletes in steps, so that event writers can go in between. On SQLite it
// first reads what a step needs, without the write lock: events that old are
// rarely in memory.
func (p *DbPersister) pruneExpired(ctx context.Context, now time.Time) error {
	cutoff := now.Add(-p.Retention)
	d := db.NewDB(p.Db)
	for {
		if p.Db.Name() == "sqlite" {
			var read struct{ Data []byte }
			if err := d.Raw(ctx, readPruneBatchSQL, nil, cutoff, pruneBatchSize).Scan(&read).Error; err != nil {
				return err
			}
		}
		left := pruneBatchSize
		n, err := deleteInSteps(ctx, d, pruneBatchSize, func(tx *db.DB, n int) (int64, error) {
			n = min(n, left)
			if n == 0 {
				return 0, nil
			}
			res := tx.Exec(ctx, pruneBatchSQL, nil, cutoff, n)
			left -= n
			return res.RowsAffected, res.Error
		})
		if err != nil || n < int64(pruneBatchSize) {
			return err
		}
	}
}

// expiredEventsSQL lists the oldest expired events, never the newest event of
// all. The created_at order makes the planner walk the created_at index and
// stop at the cutoff; ordering by seq made it walk the primary key and filter
// every retained row, under the write lock, on every sweep.
const expiredEventsSQL = "SELECT seq FROM event_records WHERE created_at < ? AND seq < (SELECT MAX(seq) FROM event_records) " +
	"ORDER BY created_at LIMIT ?"

// pruneBatchSQL deletes one batch of expired events.
const pruneBatchSQL = "DELETE FROM event_records WHERE seq IN (" + expiredEventsSQL + ")"

// readPruneBatchSQL makes SQLite read the pages that pruneBatchSQL needs: the
// rows to the end of their data. What it returns means nothing.
const readPruneBatchSQL = "SELECT MAX(SUBSTR(data, -1)) AS data FROM event_records WHERE seq IN (" + expiredEventsSQL + ")"

// pruneBatchSize is how many events one retention delete removes at most.
// A variable so tests can make it small.
var pruneBatchSize = 1000
