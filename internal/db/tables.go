package db

import (
	"context"

	"gorm.io/gorm"
)

// HasTable reports whether model's table exists. Unlike gorm's own HasTable it
// doesn't call a table missing because asking failed.
func (db *DB) HasTable(ctx context.Context, model any) (bool, error) {
	stmt := &gorm.Statement{DB: db.cli}
	if err := stmt.Parse(model); err != nil {
		return false, err
	}
	query := "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?"
	if db.cli.Name() == "postgres" {
		query = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ?"
	}
	var n int64
	err := db.Raw(ctx, query, nil, stmt.Schema.Table).Scan(&n).Error
	return n > 0, err
}
