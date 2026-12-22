package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/space"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/gt"
	"gorm.io/gorm"
)

// An account is deleted in two steps, in the reference's order: unlink it,
// tell relays, then clean up what it leaves.
//
//  1. One transaction removes the account, its sessions, grants and spaces,
//     stores the #account event that announces this, and records an
//     AccountDeletion.
//  2. What there can be a lot of is removed in batches: the repo, blobs, and
//     the records and members of spaces. Everyone else's writes would wait for
//     this in the first step.
//  3. The account's past events go in the background, and then the
//     AccountDeletion. Replays leave them out from the first step on. The
//     reference removes them in the first step. Here that waits for the next
//     pass over all events: see deletedEventsRest.
//
// Once the first is done the account doesn't exist. Only a request that began
// before can still come upon what is left, so getRepo looks for the account in
// the statement that reads its blocks. The second makes way for all other writers
// (see deleteInSteps), and can take long: minutes, or more than an hour for a large account whose
// blocks aren't in memory. It is done for one account after the other. If it is
// interrupted, accountDeletionRoutine does it again. createAccount does it if the DID
// comes back first, and so never stores a new account beside what the old one left.

// deletionAnswerWait is how long the answer to a deletion waits for the second step.
// The first is all that the client has to know of. If the second has to wait for that of
// another account, the answer doesn't wait. A variable, so that tests can make it short.
var deletionAnswerWait = 10 * time.Second

// deleteAccount removes an account. allowed, unless it is nil, is asked about
// the account as it is when it is removed, and says why it can't be. Without
// it an account that isn't here is announced as deleted all the same, as in
// the reference.
func (s *Server) deleteAccount(ctx context.Context, did string, allowed func(*models.Repo) error) error {
	// From here on the client going away changes nothing.
	ctx = context.WithoutCancel(ctx)

	// Deletion must serialize with lazy index backfill and blob publication,
	// not just ordinary repository writes, and with the DID's return.
	unlock := sync.OnceFunc(s.lockRepoWrite(did))
	defer unlock()

	var repo models.Repo
	if allowed != nil {
		err := s.db.First(ctx, &repo, models.Repo{Did: did}).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return errNoSuchAccount
		}
		if err != nil {
			return fmt.Errorf("looking up the account: %w", err)
		}
		if err := allowed(&repo); err != nil {
			return err
		}
	}

	var sessions []int64
	if err := s.db.Raw(ctx, "SELECT id FROM oauth_tokens WHERE sub = ?", nil, did).Scan(&sessions).Error; err != nil {
		return fmt.Errorf("listing the account's OAuth sessions: %w", err)
	}
	err := s.unlinkAccount(ctx, did, &repo, allowed)
	var refused *xrpc.Error
	if errors.As(err, &refused) {
		return err
	}
	s.signingKeys.forget(did)
	if err != nil {
		// A COMMIT can take effect and still report an error.
		var done int64
		if lookupErr := s.db.Client().WithContext(ctx).Model(&models.AccountDeletion{}).Where("did = ?", did).Count(&done).Error; lookupErr != nil || done == 0 {
			return fmt.Errorf("deleting the account: %w", errors.Join(err, lookupErr))
		}
		s.logger.Warn("an account was deleted although its transaction reported an error", "did", did, "error", err)
	}

	s.openRepo(did)

	// Not with the account's lock: the DID may come back while this waits for its turn.
	unlock()
	cleaned := make(chan struct{})
	release, next := s.accountDeletions.turn.tryLock("")
	ctx, end, ok := s.accountDeletions.begin()
	if !ok { // the server stops, and the next start does the rest
		if next {
			release()
		}
		return nil
	}
	go func() {
		defer end()
		defer close(cleaned)
		if !next {
			var err error
			if release, err = s.accountDeletions.turn.lock(ctx, ""); err != nil {
				return
			}
		}
		defer release()
		unlock, err := s.waitForRepoWrite(ctx, did)
		if err != nil {
			return
		}
		defer unlock()
		if err := s.finishAccountDeletion(ctx, did); err != nil && ctx.Err() == nil {
			s.logger.Error("removing what a deleted account left; will try again", "did", did, "error", err)
		}
		// There can be thousands. If this stops halfway, the hourly cleanup does it.
		if err := s.deleteUsedRefreshTokens(ctx, sessions); err != nil && ctx.Err() == nil {
			s.logger.Error("removing the used refresh tokens of a deleted account; will try again", "did", did, "error", err)
		}
	}()
	if next {
		select {
		case <-cleaned:
		case <-time.After(deletionAnswerWait):
		}
	}
	return nil
}

// unlinkAccount is the first step of a deletion. repo is the account as
// allowed has seen it.
func (s *Server) unlinkAccount(ctx context.Context, did string, repo *models.Repo, allowed func(*models.Repo) error) error {
	return s.evtpersister.persistEvents(ctx, func(dtx *db.DB) ([]*firehose.Event, error) {
		tx := dtx.Client().WithContext(ctx)
		if err := s.deleteAccountState(tx, did); err != nil {
			return nil, err
		}
		if err := execAll(tx, did,
			"DELETE FROM reserved_keys WHERE did = ?",
			"DELETE FROM invite_code_uses WHERE code IN (SELECT code FROM invite_codes WHERE did = ?)",
			"DELETE FROM invite_codes WHERE did = ?",
			"DELETE FROM two_factor_credentials WHERE did = ?",
			"DELETE FROM two_factor_backup_codes WHERE did = ?",
			"DELETE FROM actors WHERE did = ?",
			"DELETE FROM unfinished_imports WHERE did = ?",
			"DELETE FROM lexicons WHERE did = ?",
		); err != nil {
			return nil, err
		}

		// Takedowns take the repository lock, so allowed still holds for
		// them; the condition here is defence in depth. Password resets and
		// new deletion codes do not take the lock, so the DELETE also matches
		// only the password hash and code that allowed saw.
		del := tx.Where("did = ?", did)
		if allowed != nil {
			del = del.Where("takedown_ref IS NULL AND password = ? AND account_delete_code = ?", repo.Password, repo.AccountDeleteCode)
		}
		res := del.Delete(&models.Repo{})
		if res.Error != nil {
			return nil, fmt.Errorf("deleting the repo row: %w", res.Error)
		}
		if res.RowsAffected != 1 && allowed != nil {
			var now models.Repo
			if err := tx.Raw("SELECT * FROM repos WHERE did = ?", did).Scan(&now).Error; err != nil {
				return nil, err
			}
			if now.Did == "" {
				return nil, errNoSuchAccount
			}
			if err := allowed(&now); err != nil {
				return nil, err
			}
			return nil, errors.New("the account changed during its deletion")
		}
		// Nobody else stores events now, so the one below comes after MAX(seq). The
		// DID may have an older deletion, if it came back in between.
		if err := tx.Exec("INSERT INTO account_deletions (did, created_at, events_before) VALUES (?, ?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM event_records)) "+
			"ON CONFLICT (did) DO UPDATE SET created_at = excluded.created_at, events_before = excluded.events_before, events_only = false", did, time.Now()).Error; err != nil {
			return nil, fmt.Errorf("recording the deletion: %w", err)
		}
		return []*firehose.Event{{RepoAccount: &comatproto.SyncSubscribeRepos_Account{
			DID: did, Active: false, Status: gt.Some("deleted"), Time: httpclient.FormatISO8601(time.Now()),
		}}}, nil
	})
}

// accountDeletionBatch is the most rows of a deleted account that one statement
// removes. A variable so tests can make it small.
var accountDeletionBatch = 2000

// stillDeleted is part of each statement that removes what a deleted account left. Another
// server may be finishing the same deletion, as the write lock is in the memory of each: at
// an update both can run. Once one of them has marked it as done, the DID may have an account
// again, whose rows the other one must leave alone. That account can be deleted as well by
// then, so this names the deletion by its number too.
const stillDeleted = "EXISTS (SELECT 1 FROM account_deletions d WHERE d.did = @did AND d.events_before = @before AND NOT d.events_only)"

// finishAccountDeletion removes what a deleted account left behind, if
// anything, but for its events. The caller holds the account's write lock.
func (s *Server) finishAccountDeletion(ctx context.Context, did string) error {
	conn := s.db.Client().WithContext(ctx)
	var pending []models.AccountDeletion
	if err := conn.Find(&pending, "did = ? AND NOT events_only", did).Error; err != nil || len(pending) == 0 {
		return err
	}
	if pending[0].EventsBefore == nil {
		if err := s.hidePastEvents(ctx); err != nil {
			return err
		}
		if err := conn.Find(&pending, "did = ? AND NOT events_only", did).Error; err != nil || len(pending) == 0 || pending[0].EventsBefore == nil {
			return err
		}
	}
	before := *pending[0].EventsBefore
	// This version never stores an account that has an unfinished deletion. An
	// older one that ran in between doesn't know of them, and may have let the
	// DID come back. Its data is now that account's, but for the old events.
	if exists, err := s.accountExists(ctx, did); err != nil {
		return err
	} else if exists {
		s.logger.Warn("an account came back before its deletion was finished; leaving what is stored for it", "did", did)
		return conn.Exec("UPDATE account_deletions SET events_only = true WHERE did = ? AND events_before = ?", did, before).Error
	}
	s.logger.Info("removing what a deleted account left", "did", did)
	start, blocks := time.Now(), int64(0)

	if s.s3Config != nil && s.s3Config.BlobstoreEnabled {
		var stored [][]byte
		if err := conn.Raw("SELECT DISTINCT cid FROM blobs WHERE did = ? AND storage = 's3'", did).Scan(&stored).Error; err != nil {
			return fmt.Errorf("listing the account's blobs: %w", err)
		}
		var keys []cidutil.Key
		for _, raw := range stored {
			c, err := cidutil.CastKey(raw)
			if err != nil {
				s.logger.Warn("skipping invalid S3 blob CID", "did", did, "error", err)
				continue
			}
			keys = append(keys, c)
		}
		// Before the rows that name them, so that none is forgotten if this
		// stops halfway. What S3 refuses is logged.
		if len(keys) > 0 {
			s.deleteS3Blobs(ctx, did, keys)
		}
		var hidden []string
		if err := conn.Raw("SELECT s3_key FROM takedowns WHERE did = ? AND s3_key <> ''", did).Scan(&hidden).Error; err != nil {
			return fmt.Errorf("listing the account's taken-down blobs: %w", err)
		}
		if len(hidden) > 0 {
			s.deleteS3Objects(ctx, did, hidden)
		}
	}

	for _, stmt := range []struct {
		sql string
		// large rows are removed fewer at a time
		share int
		// the space table it is about (see spaceTableExists)
		space any
	}{
		{sql: "DELETE FROM blocks WHERE did = @did AND cid IN (SELECT cid FROM blocks WHERE did = @did LIMIT @n)"},
		{sql: "DELETE FROM recent_blocks WHERE did IN (SELECT did FROM recent_blocks WHERE did = @did LIMIT @n)"},
		{sql: "DELETE FROM repeated_records WHERE did = @did AND cid IN (SELECT cid FROM repeated_records WHERE did = @did LIMIT @n)"},
		{sql: "DELETE FROM records WHERE did = @did AND (nsid, rkey) IN (SELECT nsid, rkey FROM records WHERE did = @did LIMIT @n)"},
		{sql: "DELETE FROM public_blob_refs WHERE did = @did AND (nsid, rkey, blob_cid) IN (SELECT nsid, rkey, blob_cid FROM public_blob_refs WHERE did = @did LIMIT @n)"},
		{sql: "DELETE FROM public_blob_indices WHERE did IN (SELECT did FROM public_blob_indices WHERE did = @did LIMIT @n)"},
		{sql: "DELETE FROM takedowns WHERE did = @did AND subject IN (SELECT subject FROM takedowns WHERE did = @did LIMIT @n)"},
		// Accounts can still have database-backed files after switching to S3.
		{sql: "DELETE FROM blob_parts WHERE (blob_id, idx) IN (SELECT p.blob_id, p.idx FROM blobs b JOIN blob_parts p ON p.blob_id = b.id WHERE b.did = @did LIMIT @n)", share: 20},
		{sql: "DELETE FROM blobs WHERE id IN (SELECT id FROM blobs WHERE did = @did LIMIT @n)"},
		{sql: "DELETE FROM space_records WHERE uri IN (SELECT uri FROM space_records WHERE did = @did LIMIT @n)", space: &models.SpaceRecord{}},
		{sql: "DELETE FROM space_record_blobs WHERE (blob_cid, record_uri) IN (SELECT blob_cid, record_uri FROM space_record_blobs WHERE did = @did LIMIT @n)", space: &models.SpaceRecordBlob{}},
		{sql: "DELETE FROM space_record_oplogs WHERE did = @did AND (space, rev, idx) IN (SELECT space, rev, idx FROM space_record_oplogs WHERE did = @did LIMIT @n)", space: &models.SpaceRecordOplog{}},
		{sql: "DELETE FROM memberspace_members WHERE did = @did AND (space, member_did) IN (SELECT space, member_did FROM memberspace_members WHERE did = @did LIMIT @n)", space: &models.MemberspaceMember{}},
		{sql: "DELETE FROM space_writers WHERE did = @did AND (space, writer_did) IN (SELECT space, writer_did FROM space_writers WHERE did = @did LIMIT @n)", space: &models.SpaceWriter{}},
	} {
		if stmt.space != nil {
			if exists, err := s.spaceTableExists(conn, stmt.space, did); err != nil {
				return err
			} else if !exists {
				continue
			}
		}
		limit := max(accountDeletionBatch/max(stmt.share, 1), 1)
		n, err := deleteInSteps(ctx, s.db, limit, func(tx *db.DB, n int) (int64, error) {
			if tx.Client().Name() == "postgres" {
				// The other server's step may be deleting the same rows. This one would
				// skip them, and take fewer than n for the end. On SQLite one waits for
				// the other anyway.
				if err := tx.Client().Exec("SELECT 1 FROM account_deletions WHERE did = ? FOR UPDATE", did).Error; err != nil {
					return 0, err
				}
			}
			res := tx.Client().Exec(stmt.sql+" AND "+stillDeleted, map[string]any{"did": did, "n": n, "before": before})
			return res.RowsAffected, res.Error
		})
		if err != nil {
			return fmt.Errorf("%s: %w", stmt.sql, err)
		}
		if strings.HasPrefix(stmt.sql, "DELETE FROM blocks ") {
			blocks = n
		}
	}
	done := conn.Exec("UPDATE account_deletions SET events_only = true WHERE did = ? AND events_before = ? AND NOT events_only", did, before)
	if done.Error != nil {
		return done.Error
	}
	if done.RowsAffected == 0 {
		s.logger.Info("another process has removed what a deleted account left", "did", did)
		return nil
	}
	s.logger.Info("removed what a deleted account left", "did", did, "blocks", blocks, "duration", time.Since(start).Round(time.Millisecond).String())
	return nil
}

// hidePastEvents does what the deletion's transaction does in this version, for the
// deletions that an older one began: it says which events of the accounts are past. They
// end with the newest event that says that the account is deleted, also if the DID has
// come back since. If that event has expired, so has everything before it.
func (s *Server) hidePastEvents(ctx context.Context) error {
	conn := s.db.Client().WithContext(ctx)
	var dids []string
	if err := conn.Raw("SELECT did FROM account_deletions WHERE events_before IS NULL").Scan(&dids).Error; err != nil || len(dids) == 0 {
		return err
	}
	var events []models.EventRecord
	if err := conn.Raw("SELECT seq, did, type, data FROM event_records WHERE type = ? AND did IN (SELECT did FROM account_deletions WHERE events_before IS NULL)", firehose.TypeAccount).Scan(&events).Error; err != nil {
		return fmt.Errorf("looking up the events of deletions: %w", err)
	}
	before := map[string]int64{}
	for _, e := range events {
		evt, err := firehose.UnmarshalStored(e.Type, e.Data)
		if err != nil {
			return fmt.Errorf("event %d: %w", e.Seq, err)
		}
		if evt.RepoAccount.Status.ValOr("") == "deleted" {
			before[e.Did] = max(before[e.Did], e.Seq)
		}
	}
	for _, did := range dids {
		if err := conn.Exec("UPDATE account_deletions SET events_before = ? WHERE did = ? AND events_before IS NULL", before[did], did).Error; err != nil {
			return err
		}
	}
	return nil
}

// accountDeletionRoutine removes what deleted accounts left, if the server stopped or
// something failed before that was done, and now and then their past events.
func (s *Server) accountDeletionRoutine(ctx context.Context) {
	ticker := time.NewTicker(accountCleanupInterval)
	defer ticker.Stop()
	var due time.Time      // the next pass over the events
	for ctx.Err() == nil { // both may be ready below
		if err := s.finishAccountDeletions(ctx); err != nil && ctx.Err() == nil {
			s.logger.Error("finishing interrupted account deletions", "error", err)
		}
		s.sayWhenDone(ctx)
		if start := time.Now(); !start.Before(due) {
			if err := s.removeDeletedEvents(ctx); err != nil && ctx.Err() == nil {
				s.logger.Error("removing the past events of deleted accounts; will try again", "error", err)
			}
			due = time.Now().Add(deletedEventsRest * time.Since(start))
			s.sayWhenDone(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// deletedEventsPage is how many events removeDeletedEvents looks at in one go. A
// variable so tests can make it small.
var deletedEventsPage = 2000

const deletedEventsPause = 9 // times as long as a page took

// deletedEventsRest is how many times as long as the last pass over the events took the
// next one waits. Nobody sees these events meanwhile, but each pass reads the whole log,
// for one deleted account as for a thousand. With the pauses in a pass, less than 1% of the
// time goes into this. If a pass takes up to a minute, the events are gone after about 10
// minutes (see accountCleanupInterval), and if it takes an hour, after half a day. They
// never stay longer than the events of others, which expire. A variable so tests can change
// it.
var deletedEventsRest time.Duration = 10

// removeDeletedEvents removes the past events of deleted accounts, which are no longer
// replayed. It goes through all stored events, as they have no index by DID, for all
// those accounts at once. It reads without the write lock, and pauses for others. The
// event of the deletion stays: consumers need it, and it keeps seqs from going back (see
// NewDbPersister).
func (s *Server) removeDeletedEvents(ctx context.Context) error {
	conn := s.db.Client().WithContext(ctx)
	var done []models.AccountDeletion
	if err := conn.Find(&done, "events_only").Error; err != nil || len(done) == 0 {
		return err
	}
	var end int64
	for _, d := range done {
		end = max(end, *d.EventsBefore)
	}
	began, removed := time.Now(), int64(0)
	for from := int64(0); ; {
		start := time.Now()
		var to int64
		if err := conn.Raw("SELECT COALESCE(MAX(seq), 0) FROM (SELECT seq FROM event_records WHERE seq > ? AND seq < ? ORDER BY seq LIMIT ?) page", from, end, deletedEventsPage).Scan(&to).Error; err != nil {
			return err
		}
		if to == 0 {
			break
		}
		// To the end of the data, as in readPruneBatchSQL.
		var events []models.EventRecord
		if err := conn.Raw("SELECT seq, SUBSTR(data, LENGTH(data)) AS data FROM event_records e WHERE seq > ? AND seq <= ? AND "+ofDeletedAccount, from, to).Scan(&events).Error; err != nil {
			return err
		}
		var seqs []int64
		for _, e := range events {
			seqs = append(seqs, e.Seq)
		}
		n, err := deleteInSteps(ctx, s.db, deletedEventsPage, func(tx *db.DB, n int) (int64, error) {
			n = min(n, len(seqs))
			if n == 0 {
				return 0, nil
			}
			if err := tx.Client().Exec("DELETE FROM event_records WHERE seq IN ?", seqs[:n]).Error; err != nil {
				return 0, err
			}
			seqs = seqs[n:]
			return int64(n), nil
		})
		if removed += n; err != nil {
			return err
		}
		from = to
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(deletedEventsPause*time.Since(start), maxCheckPause)):
		}
	}
	for _, d := range done {
		// Unless the DID came back meanwhile and was deleted again.
		if err := conn.Exec("DELETE FROM account_deletions WHERE did = ? AND events_only AND events_before = ?", d.Did, *d.EventsBefore).Error; err != nil {
			return err
		}
	}
	s.logger.Info("removed the past events of deleted accounts", "accounts", len(done), "events", removed, "duration", time.Since(began).Round(time.Millisecond).String())
	return nil
}

// finishAccountDeletions finishes the deletions that were interrupted.
func (s *Server) finishAccountDeletions(ctx context.Context) error {
	var dids []string
	if err := s.db.Client().WithContext(ctx).Model(&models.AccountDeletion{}).Where("NOT events_only").Order("created_at, did").Pluck("did", &dids).Error; err != nil {
		return err
	}
	var errs []error
	for _, did := range dids {
		release, err := s.accountDeletions.turn.lock(ctx, "")
		if err != nil {
			return err
		}
		unlock, err := s.waitForRepoWrite(ctx, did)
		if err != nil {
			release()
			return err
		}
		if err := s.finishAccountDeletion(ctx, did); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", did, err))
		}
		unlock()
		release()
	}
	return errors.Join(errs...)
}

// deleteAccountState removes the account's sessions, grants and space data.
func (s *Server) deleteAccountState(tx *gorm.DB, did string) error {
	if err := execAll(tx, did, db.EndPasswordSessionsSQL...); err != nil {
		return err
	}
	if err := deleteAccountGrants(tx, did); err != nil {
		return err
	}
	return s.deleteAccountSpaces(tx, did)
}

// deleteAccountGrants removes the account's app passwords and OAuth state, but
// for the hashes of used refresh tokens, which are good for nothing without
// their session (see deleteUsedRefreshTokens).
// Grants are checked against the account's session_version; a recreated DID gets a fresh one
// (initialSessionVersion), but nothing issued to the deleted account should
// outlive it either way.
func deleteAccountGrants(tx *gorm.DB, did string) error {
	return execAll(tx, did,
		"DELETE FROM app_passwords WHERE did = ?",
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

// deleteAccountSpaces removes the account's spaces; finishAccountDeletion
// removes their records, members and writers. The reference keeps
// these tables in the account's own store and deletes the store with the
// account (ActorStore.destroy); here they share one database and carry the
// account's DID in did, so they are deleted by it. Rows in other accounts'
// spaces that name this one (memberspace_members.member_did,
// space_writers.writer_did) belong to those accounts, as in the reference.
// revoked_space_credentials and space_used_jtis are global in the reference
// too and stay.
func (s *Server) deleteAccountSpaces(tx *gorm.DB, did string) error {
	prefix := space.SpaceURIPrefix + did + "/"
	column := byBytes("space", tx.Dialector.Name() == "postgres")
	for _, d := range []struct {
		model any
		query string
		args  []any
	}{
		{&models.Space{}, "did = ?", []any{did}},
		{&models.SpacePolicy{}, "did = ?", []any{did}},
		{&models.SpaceRepo{}, "did = ?", []any{did}},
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
		// What starts with prefix, byte for byte: '0' comes after '/'. LIKE
		// would need escaping (a DID may contain % and _) and is
		// case-insensitive on SQLite.
		{&models.SpaceSyncerNotificationRetry{}, column + " >= ? AND " + column + " < ?", []any{prefix, strings.TrimSuffix(prefix, "/") + "0"}},
	} {
		if exists, err := s.spaceTableExists(tx, d.model, did); err != nil {
			return err
		} else if !exists {
			continue
		}
		if err := tx.Where(d.query, d.args...).Delete(d.model).Error; err != nil {
			return fmt.Errorf("delete %T: %w", d.model, err)
		}
	}
	return nil
}

// spaceTableExists reports whether there is a space table to delete an
// account's rows from. One that the space migration failed to create is
// skipped with a warning rather than failing every deletion: the migration is
// not fatal at startup. It is checked up front, not by catching the error,
// because on Postgres a failed statement aborts the whole transaction.
func (s *Server) spaceTableExists(tx *gorm.DB, model any, did string) (bool, error) {
	exists, err := db.NewDB(tx).HasTable(tx.Statement.Context, model)
	if err != nil {
		return false, fmt.Errorf("looking for the table of %T: %w", model, err)
	}
	if !exists {
		s.logger.Warn("space table missing; not deleting the account's rows from it", "model", fmt.Sprintf("%T", model), "did", did)
	}
	return exists, nil
}
