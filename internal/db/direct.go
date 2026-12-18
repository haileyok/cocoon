package db

import (
	"context"
	"time"

	"gorm.io/gorm"
)

// Do runs a statement that returns no rows, and returns how many it changed.
//
// On SQLite it goes past gorm, which takes longer over a small write than SQLite does.
// It is for the statements that most writes consist of. And a statement that has begun
// goes on when ctx ends, so that the driver doesn't start a goroutine for each. In a
// transaction the next one fails then.
func (db *DB) Do(ctx context.Context, query string, args ...any) (int64, error) {
	pool := db.direct()
	if pool == nil {
		res := db.cli.WithContext(ctx).Exec(query, args...)
		return res.RowsAffected, res.Error
	}
	var changed int64
	start := time.Now()
	res, err := pool.ExecContext(context.WithoutCancel(ctx), query, args...)
	if err == nil {
		changed, err = res.RowsAffected()
	}
	db.logDirect(ctx, start, query, changed, err)
	return changed, err
}

// Strings runs a statement that returns rows of one string, as Do does.
func (db *DB) Strings(ctx context.Context, query string, args ...any) (all []string, err error) {
	pool := db.direct()
	if pool == nil {
		err := db.cli.WithContext(ctx).Raw(query, args...).Scan(&all).Error
		return all, err
	}
	start := time.Now()
	defer func() { db.logDirect(ctx, start, query, int64(len(all)), err) }()
	rows, err := pool.QueryContext(context.WithoutCancel(ctx), query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		all = append(all, s)
	}
	return all, rows.Err()
}

// direct returns what a statement can run on without gorm, or nil: PostgreSQL has
// another way to write arguments. See also ReadThroughDriver.
func (db *DB) direct() gorm.ConnPool {
	pool := db.cli.Statement.ConnPool
	switch p := pool.(type) {
	case *SQLitePool:
		if p.watched.Load() {
			return nil
		}
	case *sqliteTx:
		if p.pool.watched.Load() {
			return nil
		}
	}
	if db.cli.Dialector.Name() != "sqlite" {
		return nil
	}
	return pool
}

// logDirect logs what gorm would.
func (db *DB) logDirect(ctx context.Context, start time.Time, query string, rows int64, err error) {
	if err != nil || time.Since(start) > SlowQuery {
		db.cli.Logger.Trace(ctx, start, func() (string, int64) { return query, rows }, err)
	}
}
