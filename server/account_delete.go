package server

import (
	"fmt"
	"strings"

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
	// A DID may contain % and _, which LIKE would read as wildcards.
	prefix := likeEscaper.Replace(space.SpaceURIPrefix+did+"/") + "%"
	if err := tx.Where(`space LIKE ? ESCAPE '\'`, prefix).Delete(&models.SpaceSyncerNotificationRetry{}).Error; err != nil {
		return fmt.Errorf("delete space syncer notification retries: %w", err)
	}
	return nil
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)
