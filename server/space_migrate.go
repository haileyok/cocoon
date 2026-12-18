package server

import (
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// migrateSpaceTables creates or updates the space tables.
//
// The experimental spaces support that was merged and then reverted (#125,
// #136) created space_records, space_repos and space_writers with different
// primary keys. AutoMigrate can't change a primary key, and it stops at the
// first table it fails on, so a PDS that ran that version was left without
// most of today's space tables. A table whose primary key columns don't
// match is renamed aside, keeping its rows, and recreated.
//
// Each table migrates on its own so one failure doesn't block the rest. All
// failures are returned together. A cancelled context ends the migration at
// the next step instead.
func migrateSpaceTables(db *gorm.DB, logger *slog.Logger) error {
	var errs []error
	stopped := func() error { return db.Statement.Context.Err() }
	legacyErr := migrateSimplespace(db, logger)
	if legacyErr != nil {
		errs = append(errs, fmt.Errorf("simplespace tables: %w", legacyErr))
	}
	for _, model := range models.SpaceModels() {
		if err := stopped(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		// Until the legacy tables are converted, don't create the tables that
		// replace them: an empty memberspace_members next to a legacy
		// simplespace_members would hide the rows from the next attempt.
		if legacyErr != nil {
			switch model.(type) {
			case *models.SpacePolicy, *models.MemberspaceMember:
				continue
			}
		}
		if err := moveIncompatibleTable(db, model, logger); err != nil {
			errs = append(errs, fmt.Errorf("%T: %w", model, err))
			continue
		}
		if err := db.AutoMigrate(model); err != nil {
			errs = append(errs, fmt.Errorf("%T: %w", model, err))
		}
	}
	if err := stopped(); err != nil {
		return errors.Join(append(errs, err)...)
	}
	// An older version's index, the start of idx_space_record_blobs_did_cid. It
	// makes it again when it starts on this database.
	if db.Migrator().HasIndex(&models.SpaceRecordBlob{}, "idx_space_record_blobs_did_cid") {
		if err := db.Exec("DROP INDEX IF EXISTS idx_space_record_blobs_did").Error; err != nil {
			errs = append(errs, fmt.Errorf("space blob index: %w", err))
		}
	}
	if err := migrateSpaceURIs(db, logger); err != nil {
		errs = append(errs, fmt.Errorf("space uris: %w", err))
	} else if err := placeSpaceBlobs(db); err != nil {
		errs = append(errs, fmt.Errorf("spaces of blobs: %w", err))
	}
	// On Postgres idx_space_record_uri has the database's collation, so it
	// can't serve a query in byte order (spaceStore.byBytes). SQLite has only
	// byte order, and no collation called "C".
	if db.Dialector.Name() == "postgres" {
		if err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_space_record_uri_bytes ON space_records (did, space, uri COLLATE "C")`).Error; err != nil {
			errs = append(errs, fmt.Errorf("space record index: %w", err))
		}
	}
	return errors.Join(errs...)
}

// placeSpaceBlobs gives the links that an older version wrote the space of their
// record. They are in a partial index of their own, so a start that finds none
// reads nothing for the others. One whose record is gone belongs nowhere.
func placeSpaceBlobs(db *gorm.DB) error {
	if err := db.Exec("CREATE INDEX IF NOT EXISTS idx_space_record_blobs_unplaced ON space_record_blobs (record_uri) WHERE space = ''").Error; err != nil {
		return err
	}
	return db.Exec(placeSpaceBlobsQuery).Error
}

const placeSpaceBlobsQuery = `UPDATE space_record_blobs SET space = (SELECT r.space FROM space_records r WHERE r.uri = record_uri)
	WHERE space = '' AND EXISTS (SELECT 1 FROM space_records r WHERE r.uri = record_uri)`

// moveIncompatibleTable renames model's table if it is a different table
// under the same name: it lacks a column the model requires (a primary key,
// or NOT NULL without a default, which AutoMigrate can't add to a table with
// rows) and has columns the model doesn't know. A table that only lacks a
// newly required column is left alone, since its rows are real data.
func moveIncompatibleTable(db *gorm.DB, model any, logger *slog.Logger) error {
	m := db.Migrator()
	if !m.HasTable(model) {
		return nil
	}
	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(model); err != nil {
		return err
	}
	// Read the real column list; the SQLite driver's HasColumn only
	// pattern-matches the table's CREATE statement.
	cols, err := m.ColumnTypes(model)
	if err != nil {
		return err
	}
	have := make(map[string]bool, len(cols))
	for _, c := range cols {
		have[strings.ToLower(c.Name())] = true
	}
	var missing, unknown []string
	for _, f := range stmt.Schema.Fields {
		if f.DBName == "" {
			continue
		}
		required := f.PrimaryKey || (f.NotNull && !f.HasDefaultValue)
		if required && !have[strings.ToLower(f.DBName)] {
			missing = append(missing, f.DBName)
		}
	}
	for _, c := range cols {
		if stmt.Schema.LookUpField(c.Name()) == nil {
			unknown = append(unknown, c.Name())
		}
	}
	if len(missing) == 0 || len(unknown) == 0 {
		return nil
	}

	table := stmt.Schema.Table
	legacy := fmt.Sprintf("%s_legacy_%d", table, time.Now().Unix())
	logger.Warn("moving aside a space table from an older version", "table", table, "renamed_to", legacy, "missing_columns", missing, "unknown_columns", unknown)
	// Both renames or neither: a stop between them would leave the primary
	// key index clashing with the new table's on every later start.
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Migrator().RenameTable(table, legacy); err != nil {
			return err
		}
		// Postgres keeps the primary key index's name with the renamed table,
		// which would clash with the new table's.
		if tx.Dialector.Name() == "postgres" {
			if err := tx.Exec(fmt.Sprintf(`ALTER INDEX IF EXISTS %q RENAME TO %q`, table+"_pkey", legacy+"_pkey")).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// migrateSimplespace upgrades the tables of the October 22 alpha, as the
// reference's actor store migrations 006 to 009 do:
//
//   - each simplespace_configs row becomes a baseline policy in space_policies,
//     the member lists of spaces that become managedspaces are deleted, the
//     config table is dropped, and simplespace_members is renamed
//     memberspace_members;
//   - registerNotify registrations name a service rather than an endpoint and
//     have no token, so they can't be carried over: syncers re-register the
//     next time they authorize. They and the pending deletion notices queued
//     for them are dropped.
//
// Each step runs only if its legacy table is still there.
func migrateSimplespace(db *gorm.DB, logger *slog.Logger) error {
	m := db.Migrator()
	if m.HasTable("simplespace_configs") {
		if err := db.AutoMigrate(&models.SpacePolicy{}); err != nil {
			return err
		}
		err := db.Transaction(func(tx *gorm.DB) error {
			type config struct {
				Did              string
				Uri              string
				ReadPolicy       string
				ReadManagingApp  *string
				WritePolicy      string
				WriteManagingApp *string
				AppAccessType    string
				AppAllowed       string
			}
			var rows []config
			if err := tx.Table("simplespace_configs").Find(&rows).Error; err != nil {
				return err
			}
			members := "memberspace_members"
			if tx.Migrator().HasTable("simplespace_members") {
				members = "simplespace_members"
			}
			for _, c := range rows {
				policy := legacyConfigToPolicy(c.ReadPolicy, c.ReadManagingApp, c.WritePolicy, c.WriteManagingApp, c.AppAccessType, c.AppAllowed)
				j, err := policy.marshal()
				if err != nil {
					return err
				}
				if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&models.SpacePolicy{Did: c.Did, Uri: c.Uri, PolicyJson: j}).Error; err != nil {
					return err
				}
				if !policy.isMember() && tx.Migrator().HasTable(members) {
					if err := tx.Exec("DELETE FROM "+members+" WHERE did = ? AND space = ?", c.Did, c.Uri).Error; err != nil {
						return err
					}
				}
				if (c.ReadManagingApp != nil || c.WriteManagingApp != nil) && (c.ReadPolicy != "managing-app" || c.WritePolicy != "managing-app" || c.AppAccessType != "open") {
					logger.Warn("a space with a mixed configuration changed access: its managing app is now asked about both reads and writes", "space", c.Uri, "managingApp", policy.ManagingApp)
				}
			}
			return tx.Migrator().DropTable("simplespace_configs")
		})
		if err != nil {
			return err
		}
	}
	if m.HasTable("simplespace_members") {
		if m.HasTable("memberspace_members") {
			// Both exist when a rename was interrupted. Keep every member, in
			// one transaction with the drop, so a failure can't leave a stale
			// legacy table that a later attempt would merge back.
			err := db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Exec("INSERT INTO memberspace_members (did, space, member_did, " + quoteCol(tx, "read") + ", " + quoteCol(tx, "write") + ") " +
					"SELECT s.did, s.space, s.member_did, s." + quoteCol(tx, "read") + ", s." + quoteCol(tx, "write") + " FROM simplespace_members s " +
					"WHERE NOT EXISTS (SELECT 1 FROM memberspace_members m WHERE m.did = s.did AND m.space = s.space AND m.member_did = s.member_did)").Error; err != nil {
					return err
				}
				return tx.Migrator().DropTable("simplespace_members")
			})
			if err != nil {
				return err
			}
		} else if err := m.RenameTable("simplespace_members", "memberspace_members"); err != nil {
			return err
		}
	}
	for _, table := range []string{"space_credential_recipients", "space_deleted_notification_retries"} {
		if m.HasTable(table) {
			if err := m.DropTable(table); err != nil {
				return err
			}
		}
	}
	return nil
}

func quoteCol(db *gorm.DB, name string) string {
	var b strings.Builder
	db.Dialector.QuoteTo(&b, name)
	return b.String()
}

// alphaSpaceURI matches a space URI, or the start of a space record URI, in
// the format of the alphas: at://{authority}/space/{spaceType}/{skey}.
var alphaSpaceURI = regexp.MustCompile(`at://(did:[a-z]+:[^/"\s]+)/space/`)

// spaceURIColumns lists every column that holds a space URI or a space record
// URI. A json column holds them inside a JSON document instead. The space of a
// SpaceRecordBlob isn't here: placeSpaceBlobs copies it from the record afterwards.
var spaceURIColumns = []struct {
	model  any
	column string
	json   bool
}{
	{&models.Space{}, "uri", false},
	{&models.SpacePolicy{}, "uri", false},
	{&models.MemberspaceMember{}, "space", false},
	{&models.SpaceRecord{}, "uri", false},
	{&models.SpaceRecord{}, "space", false},
	{&models.SpaceRecordBlob{}, "record_uri", false},
	{&models.SpaceRepo{}, "space", false},
	{&models.SpaceRecordOplog{}, "space", false},
	{&models.SpaceRecordOplog{}, "uri", false},
	{&models.SpaceWriter{}, "space", false},
	{&models.SpaceNotifyRegistration{}, "space", false},
	{&models.SpaceNotificationRetry{}, "space", false},
	{&models.SpaceSyncerNotificationRetry{}, "space", false},
	{&models.SpaceSyncerNotificationRetry{}, "notice_json", true},
	{&models.RevokedSpaceCredential{}, "space", false},
}

// migrateSpaceURIs rewrites stored space URIs from the alpha format
// (at://{authority}/space/{spaceType}/{skey}) to the one atproto settled on
// (at:space/{authority}/{spaceType}/{skey}). Space record URIs keep their
// /{author}/{collection}/{rkey} suffix. Rows already in the new format are
// left alone, so this runs once in effect.
//
// It runs before the server listens, so a plain column is rewritten with one
// UPDATE: a statement per distinct value scans the table once per record
// where the column has no index (space_record_oplogs.uri), which on a real
// PDS takes hours.
func migrateSpaceURIs(db *gorm.DB, logger *slog.Logger) error {
	if err := indexAlphaSpaceURIs(db, logger); err != nil {
		return err
	}
	return db.Transaction(func(tx *gorm.DB) error {
		for _, c := range spaceURIColumns {
			if !tx.Migrator().HasTable(c.model) {
				continue
			}
			var n int64
			var err error
			if c.json {
				n, err = rewriteSpaceURIsInJSON(tx, c.model, c.column)
			} else {
				n, err = rewriteSpaceURIColumn(tx, c.model, c.column)
			}
			if err != nil {
				return fmt.Errorf("%T.%s: %w", c.model, c.column, err)
			}
			if n > 0 {
				logger.Info("rewrote space uris to the at:space/ format", "model", fmt.Sprintf("%T", c.model), "column", c.column, "rows", n)
			}
		}
		return nil
	})
}

// indexAlphaSpaceURIs makes the partial indexes that tell rewriteSpaceURIColumn at once
// that there is nothing to do, as there is as a rule. Without them each start would read
// the whole tables to find that out. An older version keeps them up to date, too.
//
// Making them reads the tables once. Each is there to stay as soon as it is made, so a
// start that is killed goes on with the next one.
func indexAlphaSpaceURIs(db *gorm.DB, logger *slog.Logger) error {
	told := false
	for _, c := range spaceURIColumns {
		if c.json || !db.Migrator().HasTable(c.model) {
			continue
		}
		table, name, err := alphaIndex(db, c.model, c.column)
		if err != nil {
			return err
		}
		if db.Migrator().HasIndex(c.model, name) {
			continue
		}
		if !told {
			var spaces []string
			if err := db.Model(&models.Space{}).Limit(1).Pluck("uri", &spaces).Error; err != nil {
				return err
			}
			if told = true; len(spaces) > 0 {
				logger.Info("looking for space uris in the old format; this happens once and can take minutes on a slow disk")
			}
		}
		if err := db.Exec(fmt.Sprintf("CREATE INDEX IF NOT EXISTS %s ON %s (%s) WHERE %s",
			quoteCol(db, name), quoteCol(db, table), quoteCol(db, c.column), isAlphaURI(quoteCol(db, c.column)))).Error; err != nil {
			return fmt.Errorf("%T.%s: %w", c.model, c.column, err)
		}
	}
	return nil
}

func alphaIndex(db *gorm.DB, model any, column string) (table, name string, err error) {
	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(model); err != nil {
		return "", "", err
	}
	return stmt.Schema.Table, "idx_" + stmt.Schema.Table + "_alpha_" + column, nil
}

// isAlphaURI has to be the same in the index and in the query, or the query doesn't use
// the index.
func isAlphaURI(col string) string { return col + " LIKE 'at://did:%'" }

// rewriteSpaceURIColumn rewrites a column whose values are space URIs or
// space record URIs: at://{authority}/space/{rest} becomes
// at:space/{authority}/{rest}. With s the column and i the position of the
// slash after the authority within substr(s, 6), the authority is
// substr(s, 6, i-1), "space/" is substr(s, 6+i, 6) and the rest starts at
// 12+i.
func rewriteSpaceURIColumn(tx *gorm.DB, model any, column string) (int64, error) {
	table, _, err := alphaIndex(tx, model, column)
	if err != nil {
		return 0, err
	}
	instr := "instr"
	if tx.Dialector.Name() == "postgres" {
		instr = "strpos"
	}
	col := quoteCol(tx, column)
	slash := fmt.Sprintf("%s(substr(%s, 6), '/')", instr, col)
	res := tx.Exec(fmt.Sprintf(
		"UPDATE %s SET %s = 'at:space/' || substr(%s, 6, %s - 1) || '/' || substr(%s, 12 + %s) "+
			"WHERE %s AND %s > 0 AND substr(%s, 6 + %s, 6) = 'space/'",
		quoteCol(tx, table), col, col, slash, col, slash, isAlphaURI(col), slash, col, slash))
	return res.RowsAffected, res.Error
}

// rewriteSpaceURIsInJSON rewrites space URIs inside a column of JSON
// documents, one distinct document at a time. Only the syncer notification
// retry queue has one, and it is small.
func rewriteSpaceURIsInJSON(tx *gorm.DB, model any, column string) (int64, error) {
	var olds []string
	if err := tx.Model(model).Where(column+" LIKE ?", "%at://%/space/%").Distinct().Pluck(column, &olds).Error; err != nil {
		return 0, err
	}
	var n int64
	for _, old := range olds {
		updated := alphaSpaceURI.ReplaceAllString(old, "at:space/$1/")
		if updated == old {
			continue
		}
		res := tx.Model(model).Where(column+" = ?", old).Update(column, updated)
		if res.Error != nil {
			return n, res.Error
		}
		n += res.RowsAffected
	}
	return n, nil
}
