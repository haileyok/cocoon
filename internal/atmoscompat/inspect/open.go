package inspect

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/mattn/go-sqlite3"
)

// Open connects to a cocoon database read-only.
//
// For SQLite, target is a file path to a quiescent COPY of the database. The
// file must already exist, and must not have a non-empty -wal file beside it
// (uncheckpointed WAL frames would be ignored). It is opened with mode=ro and
// _query_only=1, so SQLite refuses every write, and immutable=1, so SQLite
// takes no locks and creates no -wal or -shm files; this also lets it read a
// copy on read-only storage. immutable=1 is only safe because nothing else
// may write the copy while it is inspected. For Postgres, target is a connection URL; the connection is
// put in default_transaction_read_only and Run additionally uses a READ ONLY
// transaction.
func Open(dialect Dialect, target string) (*sql.DB, error) {
	switch dialect {
	case SQLite:
		abs, err := filepath.Abs(target)
		if err != nil {
			return nil, err
		}
		// Stat first: mode=ro never creates a file, but a clear error helps.
		if _, err := os.Stat(abs); err != nil {
			return nil, fmt.Errorf("sqlite database: %w", err)
		}
		if fi, err := os.Stat(abs + "-wal"); err == nil && fi.Size() > 0 {
			return nil, fmt.Errorf("%s-wal is not empty: the database is live or the copy was not checkpointed; "+
				"inspect a copy made with: sqlite3 <db> \".backup <copy>\" (then sqlite3 <copy> \"PRAGMA journal_mode=DELETE\")", abs)
		}
		u := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro&immutable=1&_query_only=1"}
		db, err := sql.Open("sqlite3", u.String())
		if err != nil {
			return nil, err
		}
		return db, db.Ping()
	case Postgres:
		u, err := url.Parse(target)
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			return nil, fmt.Errorf("postgres target must be a postgres:// URL")
		}
		q := u.Query()
		q.Set("default_transaction_read_only", "on")
		u.RawQuery = q.Encode()
		db, err := sql.Open("pgx", u.String())
		if err != nil {
			return nil, err
		}
		return db, db.Ping()
	default:
		return nil, fmt.Errorf("unknown dialect %q", dialect)
	}
}
