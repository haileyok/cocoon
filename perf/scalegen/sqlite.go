package main

import (
	"database/sql/driver"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mattn/go-sqlite3"
)

// database is one SQLite file that is written once, without a journal and by one
// goroutine. It skips database/sql, which would take longer than SQLite.
type database struct {
	conn  *sqlite3.SQLiteConn
	path  string
	stmts map[string]driver.Stmt
}

func openDatabase(path string, cacheKB int) (*database, error) {
	// A database that says it has a write-ahead log can't do without one.
	if err := setWAL(path, false); err != nil {
		return nil, err
	}
	c, err := (&sqlite3.SQLiteDriver{}).Open("file:" + path + "?_foreign_keys=0&_txlock=deferred")
	if err != nil {
		return nil, err
	}
	d := &database{conn: c.(*sqlite3.SQLiteConn), path: path, stmts: map[string]driver.Stmt{}}
	for _, p := range []string{"journal_mode=OFF", "synchronous=OFF", "locking_mode=EXCLUSIVE", fmt.Sprintf("cache_size=-%d", cacheKB)} {
		if _, err := d.conn.Exec("PRAGMA "+p, nil); err != nil {
			return nil, err
		}
	}
	_, err = d.conn.Exec("BEGIN", nil)
	return d, err
}

func (d *database) exec(query string, args ...driver.Value) error {
	st, ok := d.stmts[query]
	if !ok {
		var err error
		if st, err = d.conn.Prepare(query); err != nil {
			return fmt.Errorf("%s: %w", query, err)
		}
		d.stmts[query] = st
	}
	if _, err := st.Exec(args); err != nil { //nolint:staticcheck // without a context it doesn't start a goroutine
		return fmt.Errorf("%s: %w", query, err)
	}
	return nil
}

// strings returns the first column of a query's rows.
func (d *database) strings(query string) ([]string, error) {
	rows, err := d.conn.Query(query, nil)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	row := make([]driver.Value, len(rows.Columns()))
	for {
		if err := rows.Next(row); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		switch v := row[0].(type) {
		case string:
			out = append(out, v)
		case time.Time: // the column is declared as one
			out = append(out, v.UTC().Format("2006-01-02 15:04:05.999999999-07:00"))
		default:
			out = append(out, fmt.Sprint(v))
		}
	}
}

func (d *database) close() error {
	for _, st := range d.stmts {
		_ = st.Close()
	}
	if _, err := d.conn.Exec("COMMIT", nil); err != nil {
		return err
	}
	if err := d.conn.Close(); err != nil {
		return err
	}
	return setWAL(d.path, true)
}

// setWAL changes the two bytes of a database's header that say whether it has a
// write-ahead log. There must be no log.
func setWAL(path string, wal bool) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	v := byte(1)
	if wal {
		v = 2
	}
	_, err = f.WriteAt([]byte{v, v}, 18)
	return err
}

func copyFile(to, from string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

// insert makes an INSERT of so many columns.
func insert(table string, columns ...string) string {
	for i, c := range columns {
		columns[i] = `"` + c + `"`
	}
	return "INSERT INTO " + table + " (" + strings.Join(columns, ",") + ") VALUES (?" + strings.Repeat(",?", len(columns)-1) + ")"
}

// sqliteTime is how mattn/go-sqlite3 stores a time, and so how cocoon does.
func sqliteTime(us int64) string {
	return time.UnixMicro(us).UTC().Format("2006-01-02 15:04:05.999999999-07:00")
}
