package server

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/haileyok/cocoon/internal/backlinks"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
)

// sameSubjectQuery reads the records of an account and collection that have a
// backlink key. Another account can have records under the same key, so they
// must not count towards the limit. The index on the key is the one to use: the
// primary key would do for did and nsid, but reads all of the account's likes.
// Neither SQLite nor PostgreSQL uses an index for an expression like did || ”.
var sameSubjectQuery = sqliteread.NewQuery("SELECT rkey, value FROM records WHERE backlink = ? AND did || '' = ? AND nsid || '' = ? LIMIT ?")

// sameSubject returns deletes for the account's records that point at what
// create's record does: the reference PDS's getBacklinkConflicts. Call it
// under the repository's write lock. A batch holds maxWrites ops, so it leaves
// any more duplicates to the next create, as it does with those too large to
// read at once.
func sameSubject(ctx context.Context, database *db.DB, did string, create Op) ([]Op, error) {
	subject := backlinks.Subject(create.Collection, create.prepared.cbor)
	if subject == "" {
		return nil, nil
	}
	key := backlinks.KeyOf(did, create.Collection, subject)
	rows, _, err := readPage(maxWrites-1, func(limit int) (*sqliteread.Rows, error) {
		return database.ReadAll(ctx, sameSubjectQuery, key, did, create.Collection, limit)
	})
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var deletes []Op
	for rows.Next() {
		rkey := rows.String()
		// The key is a hash, and a version of cocoon without it may have
		// changed the record since.
		if backlinks.Subject(create.Collection, rows.Bytes()) == subject {
			deletes = append(deletes, Op{Type: OpTypeDelete, Collection: create.Collection, Rkey: &rkey, implied: true})
		}
	}
	return deletes, nil
}

// withoutBacklink is the condition for rows that need a backlink and have
// none. It must match the partial index's condition literally, or SQLite does
// not use the index.
var withoutBacklink = "backlink IS NULL AND nsid IN ('" + strings.Join(backlinks.Collections, "', '") + "')"

// migrateBacklinks creates the indexes on records.backlink and fills the
// column for rows written by a version of cocoon without it. Those rows are in
// a partial index of their own. It is empty once they are done, so later
// starts cost one lookup, and an older version that runs on the database in
// between puts its new rows back in it. Progress is kept in batches.
func migrateBacklinks(gdb *gorm.DB, logger *slog.Logger) error {
	for _, stmt := range []string{
		"CREATE INDEX IF NOT EXISTS idx_records_backlink ON records (backlink) WHERE backlink IS NOT NULL",
		"CREATE INDEX IF NOT EXISTS idx_records_without_backlink ON records (did, nsid, rkey) WHERE " + withoutBacklink,
	} {
		if err := gdb.Exec(stmt).Error; err != nil {
			return err
		}
	}
	const batch = 500
	done := 0
	for {
		var rows []models.Record
		if err := gdb.Raw("SELECT did, nsid, rkey, value FROM records WHERE "+withoutBacklink+" LIMIT ?", batch).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		values := make([]string, 0, len(rows))
		args := make([]any, 0, 4*len(rows))
		for _, row := range rows {
			values = append(values, "(?, ?, ?, CAST(? AS BIGINT))")
			args = append(args, row.Did, row.Nsid, row.Rkey, *backlinks.Key(row.Did, row.Nsid, row.Value))
		}
		result := gdb.Exec("WITH k (did, nsid, rkey, backlink) AS (VALUES "+strings.Join(values, ", ")+`)
			UPDATE records SET backlink = k.backlink FROM k
			WHERE records.did = k.did AND records.nsid = k.nsid AND records.rkey = k.rkey`, args...)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return fmt.Errorf("%d records were not updated", len(rows))
		}
		done += len(rows)
	}
	if done > 0 {
		logger.Info("indexed the subjects of likes, reposts, follows and blocks", "records", done)
	}
	return nil
}
