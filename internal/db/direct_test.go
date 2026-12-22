package db

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
)

// Do and Strings do the same whether they go through gorm or not, in a transaction
// and outside one, and log a failure.
func TestDirect(t *testing.T) {
	for _, watched := range []bool{false, true} {
		var log bytes.Buffer
		d, pool := openDB(t, filepath.Join(t.TempDir(), "a.db")+fileOptions, &log)
		seen := 0
		if watched {
			pool.ReadThroughDriver()
		}
		if err := d.Client().Callback().Raw().Register("count", func(*gorm.DB) { seen++ }); err != nil {
			t.Fatal(err)
		}
		createT(t, d)
		seen = 0
		check := func(d *DB) error {
			at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			null := (*int64)(nil)
			for _, q := range []struct {
				sql  string
				args []any
				want int64
			}{
				{"INSERT INTO t VALUES (?, ?), (?, ?), (?, ?)", []any{7, []byte{0, 0xff}, 8, at, 9, null}, 3},
				{"UPDATE t SET v = ? WHERE k >= ?", []any{"x", int64(8)}, 2},
				{"UPDATE t SET v = ? WHERE k > ?", []any{true, 99}, 0},
			} {
				if n, err := d.Do(t.Context(), q.sql, q.args...); err != nil || n != q.want {
					t.Errorf("watched %v: %s changed %d rows: %v", watched, q.sql, n, err)
				}
			}
			got, err := d.Strings(t.Context(), "DELETE FROM t WHERE k > ? RETURNING k || ' ' || typeof(v)", 6)
			if err != nil || strings.Join(got, ", ") != "7 blob, 8 text, 9 text" {
				t.Errorf("watched %v: deleted %q: %v", watched, got, err)
			}
			if got, err := d.Strings(t.Context(), "SELECT v FROM t WHERE k = 99"); err != nil || len(got) > 0 {
				t.Errorf("watched %v: no rows are %q: %v", watched, got, err)
			}
			return nil
		}
		_ = check(d)
		if err := d.Transaction(t.Context(), check); err != nil {
			t.Error(err)
		}
		if watched != (seen > 0) {
			t.Errorf("watched %v: gorm saw %d statements", watched, seen)
		}
		if _, err := d.Do(t.Context(), "UPDATE missing SET a = 1"); err == nil || !strings.Contains(log.String(), "missing") {
			t.Errorf("watched %v: %v, logged %q", watched, err, &log)
		}
		if _, err := d.Strings(t.Context(), "SELECT a FROM absent"); err == nil || !strings.Contains(log.String(), "absent") {
			t.Errorf("watched %v: %v, logged %q", watched, err, &log)
		}
	}
}

// A context that ends doesn't interrupt a statement, but fails the transaction.
func TestDirectInCancelledTransaction(t *testing.T) {
	d, _ := openDB(t, filepath.Join(t.TempDir(), "a.db")+fileOptions, nil)
	createT(t, d)
	ctx, cancel := context.WithCancel(t.Context())
	err := d.Transaction(ctx, func(tx *DB) error {
		if _, err := tx.Do(ctx, "UPDATE t SET v = 'changed'"); err != nil {
			return err
		}
		cancel()
		time.Sleep(20 * time.Millisecond)
		_, err := tx.Do(ctx, "DELETE FROM t")
		if err == nil {
			t.Error("a transaction goes on after its context has ended")
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "transaction has already been") {
		t.Errorf("committed: %v", err)
	}
	if got := readAllT(t, d); got != wantT {
		t.Errorf("the table has %s", got)
	}
}
