package main

import (
	"database/sql"
	"flag"
	"path/filepath"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/server"
	"github.com/urfave/cli/v2"
)

// recommit-repos and gc-blocks run the server's transactions, which rely on
// BEGIN taking the write lock. And these commands exit right after they wrote,
// so what they wrote has to be on the disk.
func TestNewDbConnection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cocoon.db")
	flags := flag.NewFlagSet("test", flag.ContinueOnError)
	flags.String("db-type", "sqlite", "")
	flags.String("db-name", path, "")
	gdb, err := newDb(cli.NewContext(cli.NewApp(), flags, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.Exec("PRAGMA journal_mode = WAL").Error; err != nil {
		t.Fatal(err)
	}
	var synchronous int
	if err := gdb.Raw("PRAGMA synchronous").Scan(&synchronous).Error; err != nil || synchronous != 2 {
		t.Errorf("synchronous is %d (%v), want 2, FULL", synchronous, err)
	}

	other, err := sql.Open(server.SQLiteDriverName, path+"?_busy_timeout=0&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tx := gdb.Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	if second, err := other.Begin(); err == nil {
		_ = second.Rollback()
		t.Error("another writer started during the transaction")
	} else if !strings.Contains(err.Error(), "database is locked") {
		t.Error(err)
	}
	if err := tx.Rollback().Error; err != nil {
		t.Fatal(err)
	}
	second, err := other.Begin()
	if err != nil {
		t.Fatalf("after the transaction: %v", err)
	}
	_ = second.Rollback()
}
