package server

import (
	"fmt"

	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/space"
	"gorm.io/gorm"
)

// deleteAccountState removes, inside the deleteAccount transaction, the
// account's rows that the handler's own statements do not cover.
func (s *Server) deleteAccountState(tx *gorm.DB, did string) error {
	if err := deleteAccountGrants(tx, did); err != nil {
		return err
	}
	if err := deleteAccountSpaces(tx, did); err != nil {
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
// after this transaction commits, under the repo write lock, so it is not
// yet among the rows deleted.
//
// The newest row in the table always survives, even if it is this
// account's: the persister resumes from MAX(seq) on startup (or from the
// clock if the table is empty), so if the process died, or persisting
// failed, before the deletion event was written, removing it would reuse
// seqs relays have already seen.
func deleteAccountEvents(tx *gorm.DB, did string) error {
	return execAll(tx, did, "DELETE FROM event_records WHERE did = ? AND seq < (SELECT MAX(seq) FROM event_records)")
}

// deleteAccountGrants removes the account's OAuth state. Grants are checked
// against the account's session_version; a recreated DID gets a fresh one
// (initialSessionVersion), but nothing issued to the deleted account should
// outlive it either way.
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

// deleteAccountSpaces removes the account's space data. The reference keeps
// these tables in the account's own store and deletes the store with the
// account (ActorStore.destroy); here they share one database and carry the
// account's DID in did, so they are deleted by it. Rows in other accounts'
// spaces that name this one (memberspace_members.member_did,
// space_writers.writer_did) belong to those accounts, as in the reference.
// revoked_space_credentials and space_used_jtis are global in the reference
// too and stay.
func deleteAccountSpaces(tx *gorm.DB, did string) error {
	for _, model := range []any{
		&models.Space{}, &models.SpacePolicy{}, &models.MemberspaceMember{},
		&models.SpaceRecord{}, &models.SpaceRecordBlob{}, &models.SpaceRepo{},
		&models.SpaceRecordOplog{}, &models.SpaceWriter{},
		&models.SpaceNotifyRegistration{}, &models.SpacesMigration{},
		// Keys reserved for migrating in, kept with the space tables; the
		// handler deletes reserved_keys likewise.
		&models.ReservedKemKey{},
	} {
		if err := tx.Where("did = ?", did).Delete(model).Error; err != nil {
			return fmt.Errorf("delete %T: %w", model, err)
		}
	}
	// This account's pending notifications as a writer, and pending notices
	// to the syncers of the spaces it governs. The retry worker would drop
	// them once the account is gone, but would send them again if the DID
	// were recreated first.
	if err := tx.Where("repo = ?", did).Delete(&models.SpaceNotificationRetry{}).Error; err != nil {
		return fmt.Errorf("delete space notification retries: %w", err)
	}
	// An exact, case-sensitive prefix comparison. LIKE would need escaping
	// (a DID may contain % and _) and is case-insensitive on SQLite.
	prefix := space.SpaceURIPrefix + did + "/"
	if err := tx.Where("substr(space, 1, length(?)) = ?", prefix, prefix).Delete(&models.SpaceSyncerNotificationRetry{}).Error; err != nil {
		return fmt.Errorf("delete space syncer notification retries: %w", err)
	}
	return nil
}
