package server

import (
	"fmt"

	"gorm.io/gorm"
)

// deleteAccountState removes, inside the deleteAccount transaction, the
// account's rows that the handler's own statements do not cover.
func (s *Server) deleteAccountState(tx *gorm.DB, did string) error {
	if err := deleteAccountGrants(tx, did); err != nil {
		return err
	}
	if s.evtpersister != nil {
		if err := deleteAccountEvents(tx, did); err != nil {
			return err
		}
	}
	return nil
}

// deleteAccountEvents removes the account's sequenced events, so a consumer
// replaying from an older cursor no longer receives its commits (record
// bytes included) for the rest of the retention window. The reference
// deletes every repo_seq row for the DID except the deletion event
// (sequencer.sequenceAccountDeletion). Here the deletion event is sequenced
// after this transaction commits, under the repo write lock, so deleting all
// of the DID's rows now leaves exactly that event.
func deleteAccountEvents(tx *gorm.DB, did string) error {
	return execAll(tx, did, "DELETE FROM event_records WHERE did = ?")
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
