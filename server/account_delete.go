package server

import (
	"context"
	"fmt"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/space"
	"gorm.io/gorm"
)

// deleteAccountState removes, inside the deleteAccount transaction, the
// account's rows that the handler's own statements do not cover.
func (s *Server) deleteAccountState(tx *gorm.DB, did string) error {
	if err := execAll(tx, did, db.EndPasswordSessionsSQL...); err != nil {
		return err
	}
	if err := deleteAccountGrants(tx, did); err != nil {
		return err
	}
	if err := s.deleteAccountSpaces(tx, did); err != nil {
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
// seqs relays have already seen. sequenceAccountDeletion removes it once
// the deletion event is stored.
func deleteAccountEvents(tx *gorm.DB, did string) error {
	return execAll(tx, did, "DELETE FROM event_records WHERE did = ? AND seq < (SELECT MAX(seq) FROM event_records)")
}

// sequenceAccountDeletion emits evt, the #account deleted event, then
// removes the account's remaining older events, as the reference's
// sequencer.sequenceAccountDeletion does. Call it after the deletion
// transaction commits, with the repo write lock still held.
//
// deleteAccountEvents had to leave the table's newest row, which may be this
// account's latest commit (on a quiet PDS, a user who posts and then deletes
// their account), so this second pass removes it once the deletion event is
// the newest row.
func (s *Server) sequenceAccountDeletion(ctx context.Context, did string, evt *firehose.Event) {
	if s.evtpersister == nil {
		// Not the running PDS: nothing stored to prune.
		s.evtman.AddEvent(ctx, evt)
		return
	}
	// Persist broadcasts as AddEvent does, and reports failure. It also fails
	// if the event was stored but the COMMIT's answer was lost, so prune all the
	// same, and leave the newest row in case it wasn't.
	if err := s.evtpersister.Persist(ctx, evt); err != nil {
		s.logger.Error("error persisting account deletion event", "did", did, "error", err)
	}
	if err := s.db.Client().WithContext(ctx).Exec("DELETE FROM event_records WHERE did = ? AND seq < ? AND seq < (SELECT MAX(seq) FROM event_records)", did, evt.RepoAccount.Seq).Error; err != nil {
		s.logger.Error("error pruning deleted account's events", "did", did, "error", err)
	}
}

// deleteAccountGrants removes the account's app passwords and OAuth state.
// Grants are checked against the account's session_version; a recreated DID gets a fresh one
// (initialSessionVersion), but nothing issued to the deleted account should
// outlive it either way.
func deleteAccountGrants(tx *gorm.DB, did string) error {
	return execAll(tx, did,
		"DELETE FROM app_passwords WHERE did = ?",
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
//
// A table the space migration failed to create is skipped with a warning
// rather than failing every deletion: the migration is not fatal at startup.
// It is checked up front, not by catching the error, because on Postgres a
// failed statement aborts the whole transaction.
func (s *Server) deleteAccountSpaces(tx *gorm.DB, did string) error {
	prefix := space.SpaceURIPrefix + did + "/"
	for _, d := range []struct {
		model any
		query string
		args  []any
	}{
		{&models.Space{}, "did = ?", []any{did}},
		{&models.SpacePolicy{}, "did = ?", []any{did}},
		{&models.MemberspaceMember{}, "did = ?", []any{did}},
		{&models.SpaceRecord{}, "did = ?", []any{did}},
		{&models.SpaceRecordBlob{}, "did = ?", []any{did}},
		{&models.SpaceRepo{}, "did = ?", []any{did}},
		{&models.SpaceRecordOplog{}, "did = ?", []any{did}},
		{&models.SpaceWriter{}, "did = ?", []any{did}},
		{&models.SpaceNotifyRegistration{}, "did = ?", []any{did}},
		{&models.SpacesMigration{}, "did = ?", []any{did}},
		// Keys reserved for migrating in, kept with the space tables; the
		// handler deletes reserved_keys likewise.
		{&models.ReservedKemKey{}, "did = ?", []any{did}},
		// This account's pending notifications as a writer, and pending
		// notices to the syncers of the spaces it governs. The retry
		// workers would drop them once the account is gone, but would send
		// them again if the DID were recreated first.
		{&models.SpaceNotificationRetry{}, "repo = ?", []any{did}},
		// An exact, case-sensitive prefix comparison. LIKE would need
		// escaping (a DID may contain % and _) and is case-insensitive on
		// SQLite.
		{&models.SpaceSyncerNotificationRetry{}, "substr(space, 1, length(?)) = ?", []any{prefix, prefix}},
	} {
		if !tx.Migrator().HasTable(d.model) {
			s.logger.Warn("space table missing; not deleting the account's rows from it", "model", fmt.Sprintf("%T", d.model), "did", did)
			continue
		}
		if err := tx.Where(d.query, d.args...).Delete(d.model).Error; err != nil {
			return fmt.Errorf("delete %T: %w", d.model, err)
		}
	}
	return nil
}
