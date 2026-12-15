package server

import (
	"bytes"
	"encoding/json"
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
