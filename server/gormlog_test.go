package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestNewGormLoggerEmitsStructuredRecords(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	gdb, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "log.db")), &gorm.Config{Logger: NewGormLogger(logger)})
	if err != nil {
		t.Fatal(err)
	}

	if err := gdb.Exec("SELECT * FROM missing_table").Error; err == nil {
		t.Fatal("expected an error for missing table")
	}

	var rec struct {
		Level     string `json:"level"`
		Msg       string `json:"msg"`
		Component string `json:"component"`
		Trace     struct {
			SQL   string `json:"sql"`
			Error string `json:"error"`
		} `json:"trace"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatalf("log output is not a single JSON record: %v\n%s", err, buf.String())
	}
	if rec.Level != "ERROR" || rec.Component != "gorm" ||
		rec.Trace.SQL != "SELECT * FROM missing_table" || rec.Trace.Error == "" {
		t.Fatalf("unexpected record: %+v", rec)
	}
}

// Bound values can be DIDs, emails, tokens or codes, so logged SQL keeps its
// placeholders.
func TestNewGormLoggerOmitsBoundValues(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	gdb, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "log.db")), &gorm.Config{Logger: NewGormLogger(logger)})
	if err != nil {
		t.Fatal(err)
	}

	const secret = "did:plc:secretvalue"
	if err := gdb.Exec("UPDATE missing_table SET did = ?", secret).Error; err == nil {
		t.Fatal("expected an error for missing table")
	}

	var rec struct {
		Trace struct {
			SQL string `json:"sql"`
		} `json:"trace"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatalf("log output is not a single JSON record: %v\n%s", err, buf.String())
	}
	if rec.Trace.SQL != "UPDATE missing_table SET did = ?" {
		t.Errorf("sql = %q, want the parameterized statement", rec.Trace.SQL)
	}
	if bytes.Contains(buf.Bytes(), []byte(secret)) {
		t.Errorf("bound value leaked into the log: %s", buf.String())
	}
}

// Callers handle record not found as an ordinary result; logging it as an
// error is noise.
func TestNewGormLoggerIgnoresRecordNotFound(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	gdb, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "log.db")), &gorm.Config{Logger: NewGormLogger(logger)})
	if err != nil {
		t.Fatal(err)
	}
	type widget struct {
		ID    uint
		Owner string
	}
	if err := gdb.AutoMigrate(&widget{}); err != nil {
		t.Fatal(err)
	}
	buf.Reset()

	var w widget
	if err := gdb.Where("owner = ?", "nobody").First(&w).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("err = %v, want record not found", err)
	}
	if buf.Len() != 0 {
		t.Errorf("record not found was logged: %s", buf.String())
	}
}
