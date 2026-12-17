package server

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/haileyok/cocoon/internal/firehose"
)

// lostAckPool is a database whose COMMITs, while lost is set, take effect but
// report an error: the connection dropped, or the client went away, before
// the answer arrived. PostgreSQL's driver does this; SQLite's cannot.
type lostAckPool struct {
	*sql.DB
	lost bool
}

type lostAckTx struct {
	*sql.Tx
	pool *lostAckPool
}

func (p *lostAckPool) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	tx, err := p.DB.BeginTx(ctx, opts)
	return &lostAckTx{tx, p}, err
}

func (t *lostAckTx) Commit() error {
	if err := t.Tx.Commit(); err != nil {
		return err
	}
	if t.pool.lost {
		return errors.New("connection reset during COMMIT")
	}
	return nil
}

// An event whose COMMIT took effect but reported an error is stored, so a
// consumer that replays sees it. Live consumers must see it too, before any
// later event: the next #commit builds on it.
func TestPersistSendsAnEventWhoseCommitOnlyLooksFailed(t *testing.T) {
	s, acct := endpointTestServer(t)
	p, err := NewDbPersister(s.db.Client(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := s.db.Client().DB()
	if err != nil {
		t.Fatal(err)
	}
	pool := &lostAckPool{DB: conn}
	p.Db = p.Db.Session(&gorm.Session{NewDB: true})
	p.Db.Statement.ConnPool = pool

	var live []int64
	p.SetEventBroadcaster(func(e *firehose.Event) { live = append(live, e.Sequence()) })
	persist := func() error { return p.Persist(context.Background(), identityEvent(acct.Did, acct.Handle)) }

	if err := persist(); err != nil {
		t.Fatal(err)
	}
	pool.lost = true
	if err := persist(); err == nil {
		t.Fatal("the lost COMMIT was not injected")
	}
	pool.lost = false
	if err := persist(); err != nil {
		t.Fatal(err)
	}

	var stored []int64
	if err := p.Playback(context.Background(), 0, func(e *firehose.Event) error {
		stored = append(stored, e.Sequence())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(stored) != 3 || !slices.Equal(live, stored) {
		t.Errorf("live consumers got %v, but the store holds %v", live, stored)
	}
}
