package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/haileyok/cocoon/internal/atmoscompat/inspect"
	"github.com/haileyok/cocoon/models"
)

func emptyDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cocoon.db")
	gdb, err := gorm.Open(sqlite.Open(path), &gorm.Config{Logger: gormlogger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.AutoMigrate(&models.Block{}, &models.Record{}, &models.EventRecord{}); err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := gdb.DB()
	_ = sqlDB.Close()
	return path
}

func TestRunPrintsEveryCategory(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"-db", emptyDB(t)}, &out); err != nil {
		t.Fatal(err)
	}
	for _, k := range inspect.Keys {
		if !strings.Contains(out.String(), k) {
			t.Errorf("output lacks %s:\n%s", k, out.String())
		}
	}
}

func TestRunJSON(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"-db", emptyDB(t), "-json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r inspect.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	if len(r.Categories) != len(inspect.Keys) {
		t.Errorf("got %d categories, want %d", len(r.Categories), len(inspect.Keys))
	}
}

func TestRunRequiresTarget(t *testing.T) {
	for _, args := range [][]string{{}, {"-db-type", "postgres"}, {"-db-type", "mysql", "-db", "x"}} {
		if err := run(args, &bytes.Buffer{}); err == nil {
			t.Errorf("run(%q) succeeded", args)
		}
	}
}
