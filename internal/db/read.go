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

// AheadConns is how many queries ReadAhead runs at once.
const AheadConns = 32

// ReadAhead runs q for the pages that it reads: they are in the system's page cache
// afterwards, for a query that comes to them soon. It has connections of its own, so it
// keeps none from ReadAll, and doesn't log what is slow. It returns nil where that can't
// help: on PostgreSQL and for a SQLite database that isn't a file. The caller has to
// close the rows.
func (db *DB) ReadAhead(ctx context.Context, q *sqliteread.Query, args ...any) (*sqliteread.Rows, error) {
	pool, ok := db.cli.Statement.ConnPool.(*SQLitePool)
	if !ok || pool.reader(ctx) == nil {
		return nil, nil
	}
	pool.readerMu.RLock()
	ahead := pool.ahead
	pool.readerMu.RUnlock()
	if ahead == nil {
		return nil, nil // closed just now
	}
	return ahead.Query(ctx, q, args...)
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
		p.ahead = sqliteread.NewAheadPool(file, AheadConns)
		p.readers.ReadFrom(p.mapping)
		p.ahead.ReadFrom(p.mapping)
	}
	p.readersKnown = true
	return p.readers
}

// MapReads has ReadAll and ReadAhead read the database file from memory from now on: from
// one mapping, which the whole process shares and keeps. Otherwise each of their
// connections copies the pages it needs with a system call for each, and again whenever
// another one has committed. See sqliteread.Mapping. Where a file can't be mapped it returns
// an error, and all stays as it was. It does nothing for a database in memory.
//
// failed is called when the disk couldn't read a page. The query gets its answer or its
// error in the usual way then, and for a minute no page is read from the mapping.
func (p *SQLitePool) MapReads(ctx context.Context, failed func()) error {
	f, err := openForever(ctx, p.DB)
	if f == nil {
		return err
	}
	m, err := sqliteread.Map(f, failed)
	if err != nil {
		return err
	}
	p.readerMu.Lock()
	defer p.readerMu.Unlock()
	p.mapping = m
	if p.readers != nil {
		p.readers.ReadFrom(m)
		p.ahead.ReadFrom(m)
	}
	return nil
}

// LookAtCached has the pages of the database file that the system has cached come from the
// mapping at once. Without it, each comes from a system call once before. It does nothing
// without MapReads.
func (p *SQLitePool) LookAtCached(ctx context.Context) error {
	p.readerMu.RLock()
	m := p.mapping
	p.readerMu.RUnlock()
	if m == nil {
		return nil
	}
	return m.Look(ctx)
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

// closeReaders closes the connections for ReadAll and ReadAhead, for good.
func (p *SQLitePool) closeReaders() {
	p.readerMu.Lock()
	defer p.readerMu.Unlock()
	if p.readers != nil {
		p.readers.Close()
		p.ahead.Close()
	}
	p.readers, p.ahead, p.readersKnown = nil, nil, true
}
