package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"gorm.io/gorm"
)

// SlowQuery is how long a query takes before it is logged.
const SlowQuery = 200 * time.Millisecond

// ReadAll runs q and returns all its rows, which the caller has to close. It is
// for the queries that most requests are answered with: on SQLite it takes
// about a third of the time that Raw does.
//
// In a transaction it is part of it. Outside one it sees every commit before
// it, like any other query.
func (db *DB) ReadAll(ctx context.Context, q *sqliteread.Query, args ...any) (*sqliteread.Rows, error) {
	if pool, ok := db.cli.Statement.ConnPool.(*SQLitePool); ok {
		if reader := pool.reader(ctx); reader != nil {
			start := time.Now()
			rows, err := reader.Query(ctx, q, args...)
			if !errors.Is(err, sqliteread.ErrOpen) {
				if err != nil || time.Since(start) > SlowQuery {
					db.cli.Logger.Trace(ctx, start, func() (string, int64) { return q.SQL(), int64(rows.Len()) }, err)
				}
				return rows, err
			}
			// There may be too many open files for one more connection,
			// while the driver still has one.
		}
	}
	return readAll(db.cli.WithContext(ctx), q, args)
}

// readAll is ReadAll by way of the driver: for PostgreSQL, in a transaction, and
// for a SQLite database that isn't a file.
func readAll(cli *gorm.DB, q *sqliteread.Query, args []any) (*sqliteread.Rows, error) {
	rows, err := cli.Raw(q.SQL(), args...).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	row, dest := make([]any, len(cols)), make([]any, len(cols))
	for i := range row {
		dest[i] = &row[i]
	}
	b := sqliteread.NewBuilder()
	for rows.Next() {
		err := rows.Scan(dest...)
		if err == nil {
			err = b.Add(row)
		}
		if err != nil {
			b.Rows().Close()
			return nil, err
		}
	}
	if err := rows.Err(); err != nil {
		b.Rows().Close()
		return nil, err
	}
	return b.Rows(), nil
}

// reader returns the connections that only read, or nil if the database isn't a
// file: each connection to one in memory may be a database of its own.
func (p *SQLitePool) reader(ctx context.Context) *sqliteread.Pool {
	p.readerMu.RLock()
	r, known := p.readers, p.readersKnown
	p.readerMu.RUnlock()
	if known {
		return r
	}
	p.readerMu.Lock()
	defer p.readerMu.Unlock()
	if p.readersKnown {
		return p.readers
	}
	file, err := databaseFile(ctx, p.DB)
	if err != nil {
		return nil // ask again next time
	}
	if file != "" {
		p.readers = sqliteread.NewPool(file)
	}
	p.readersKnown = true
	return p.readers
}

// databaseFile returns the path of the database file, or "" if there is none. SQLite
// knows best what it opened, whatever the name in the DSN was.
func databaseFile(ctx context.Context, conn *sql.DB) (file string, err error) {
	err = conn.QueryRowContext(ctx, "SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&file)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return file, err
}

// ReadThroughDriver makes ReadAll ask the driver from now on, as it does for a
// database in memory, and Do and Strings go through gorm. It is for tests that
// watch statements with gorm's callbacks, which all three go past otherwise.
func (p *SQLitePool) ReadThroughDriver() {
	p.watched.Store(true)
	p.closeReaders()
}

// HasReader tells whether ReadAll has used connections of its own.
func (p *SQLitePool) HasReader() bool {
	p.readerMu.RLock()
	defer p.readerMu.RUnlock()
	return p.readers != nil
}

// closeReaders closes the connections for ReadAll, for good.
func (p *SQLitePool) closeReaders() {
	p.readerMu.Lock()
	defer p.readerMu.Unlock()
	if p.readers != nil {
		p.readers.Close()
	}
	p.readers, p.readersKnown = nil, true
}
