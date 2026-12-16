package server

import (
	"fmt"

	"gorm.io/gorm"
)

// deleteAccountState removes, inside the deleteAccount transaction, the
// account's rows that the handler's own statements do not cover.
func (s *Server) deleteAccountState(tx *gorm.DB, did string) error {
	return deleteAccountGrants(tx, did)
}

// deleteAccountGrants removes the account's OAuth state. Grants are checked
// against the account's session_version, which starts again at 0 if the same
// DID is recreated (migrating back), so rows left behind would become valid
// again.
func deleteAccountGrants(tx *gorm.DB, did string) error {
	return execAll(tx, did,
		"DELETE FROM oauth_used_refresh_tokens WHERE oauth_token_id IN (SELECT id FROM oauth_tokens WHERE sub = ?)",
		"DELETE FROM oauth_tokens WHERE sub = ?",
		"DELETE FROM oauth_authorization_requests WHERE sub = ?",
	)
}

func execAll(tx *gorm.DB, did string, stmts ...string) error {
	for _, stmt := range stmts {
		if err := tx.Exec(stmt, did).Error; err != nil {
			return fmt.Errorf("%s: %w", stmt, err)
		}
	}
	return nil
}
