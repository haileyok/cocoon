package db

import (
	"context"
	"fmt"
	"time"
)

// walSyncDelay is how long after something was written KeepSynced has the disk write
// the WAL. What others write meanwhile shares that.
const walSyncDelay = time.Second

// KeepSynced has the disk write the WAL about a second after something was written, until
// ctx ends or an error stops it. With synchronous=NORMAL SQLite only does that when a
// checkpoint begins. Until then the system decides when, and a power loss takes with it
// what it still had: Linux writes a file about half a minute after it was changed.
//
// No writer waits for this. They add to the file meanwhile, which SQLite allows: after a
// power loss it uses the WAL up to the last whole commit. While nothing is written, this
// leaves the disk alone. If the disk doesn't answer, only this waits for it, and not even
// this once ctx ends.
//
// It returns at once where it has nothing to do: with synchronous=FULL every commit has
// the disk write the WAL, and a database in memory has none. And where writers would have
// to wait for it (see syncHoldsUpWriters).
func (p *SQLitePool) KeepSynced(ctx context.Context) error {
	conn, err := p.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var name, mode string
	var synchronous int
	for _, q := range []struct {
		query string
		value any
	}{
		{"SELECT file FROM pragma_database_list WHERE name = 'main'", &name},
		{"PRAGMA journal_mode", &mode},
		{"PRAGMA synchronous", &synchronous},
	} {
		if err := conn.QueryRowContext(ctx, q.query).Scan(q.value); err != nil {
			return err
		}
	}
	if name == "" || mode != "wal" || synchronous != 1 || syncHoldsUpWriters(name) {
		return nil
	}
	// The first time this doesn't wait. The WAL may have commits from before a crash of
	// the server, or from before this failed.
	for synced := int64(-1); ; {
		select {
		case <-p.fresh: // what was written until now is part of this
		default:
		}
		// It changes with each commit of another connection. Many writers change nothing.
		var version int64
		if err := conn.QueryRowContext(ctx, "PRAGMA data_version").Scan(&version); ctx.Err() != nil {
			return nil
		} else if err != nil {
			return err
		}
		if version != synced {
			done := make(chan error, 1)
			go func() { done <- p.syncWAL(name + "-wal") }()
			select {
			case <-ctx.Done():
				return nil
			case err := <-done:
				if err != nil {
					return err
				}
			}
			synced = version
		}
		select {
		case <-ctx.Done():
			return nil
		case <-p.fresh:
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(walSyncDelay):
		}
	}
}

// syncWAL has the disk write what the system still keeps of the WAL. SQLite has no locks
// on that file, so unlike the database (see openForever) it can be closed again.
func syncWAL(name string) error {
	f, err := openToSync(name)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syncLikeSQLite(f); err != nil {
		return fmt.Errorf("syncing %s: %w", name, err)
	}
	return nil
}
