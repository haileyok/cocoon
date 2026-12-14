package server

import (
	"log/slog"

	"gorm.io/gorm"
)

// normalizeStoredEmails lowercases emails stored before they were normalized
// on write (createAccount kept the address as typed), so that lookups, which
// lowercase their input, find every account. Two accounts whose emails differ
// only in case can't both be lowercased: the first keeps the lowercase form
// and the other is left as it is and logged, for the operator to resolve.
// Once every email is lowercase this finds nothing to do.
func normalizeStoredEmails(db *gorm.DB, logger *slog.Logger) error {
	type row struct{ Did, Email string }
	var rows []row
	if err := db.Raw("SELECT did, email FROM repos WHERE email <> lower(email) ORDER BY created_at, did").Scan(&rows).Error; err != nil {
		return err
	}
	for _, r := range rows {
		var taken int64
		if err := db.Raw("SELECT COUNT(*) FROM repos WHERE lower(email) = lower(?) AND did <> ? AND email = lower(email)", r.Email, r.Did).Scan(&taken).Error; err != nil {
			return err
		}
		if taken > 0 {
			logger.Warn("email differs only in case from another account's; left as is", "did", r.Did)
			continue
		}
		if err := db.Exec("UPDATE repos SET email = lower(email) WHERE did = ?", r.Did).Error; err != nil {
			return err
		}
	}
	return nil
}
