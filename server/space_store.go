package server

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos/cbor"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// The space store follows the reference's SpaceReader and SpaceTransactor
// (packages/pds/src/actor-store/space), scoped by the owning account's DID.

type spaceStore struct {
	db        *gorm.DB // with the context that the queries end with
	did       string
	s3Deletes []cidutil.Key
}

func (s *Server) spaceStore(tx *gorm.DB, did string) *spaceStore {
	if tx == nil {
		tx = s.db.Client()
	}
	return &spaceStore{db: tx, did: did}
}

// spaceWriteTx runs fn in a transaction on an account's space store, under the
// account's write lock, and has released both when it returns. fn must do
// nothing slow, above all no network request: the lock holds up everything else
// the account does, an admin takedown included, and on SQLite the transaction
// holds up every other account's writes. Send what fn commits afterwards.
//
// It refuses an account that was taken down, deactivated or deleted since the
// request was authenticated: those changes take the same lock.
//
// S3 deletes are queued under the lock too, so a new upload of the same blob
// sees them, and only for a transaction that committed.
func (s *Server) spaceWriteTx(ctx context.Context, did string, fn func(*spaceStore) error) error {
	return s.spaceTx(ctx, did, false, fn)
}

// spaceImportTx is spaceWriteTx for the import methods, which an account uses
// while it is deactivated, before its migration here is complete.
func (s *Server) spaceImportTx(ctx context.Context, did string, fn func(*spaceStore) error) error {
	return s.spaceTx(ctx, did, true, fn)
}

func (s *Server) spaceTx(ctx context.Context, did string, deactivatedOK bool, fn func(*spaceStore) error) error {
	unlock := s.lockRepoWrite(did)
	defer unlock()
	var st *spaceStore
	err := s.db.Client().WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		st = s.spaceStore(tx, did)
		var account models.Repo
		err := tx.Select("deactivated", "takedown_ref").Where("did = ?", did).Take(&account).Error
		switch {
		case notFound(err):
			return xrpc.NewError(403, "AccountNotFound", "Account not found")
		case err != nil:
			return err
		}
		if err := assertAccountWrites(&account, deactivatedOK); err != nil {
			return err
		}
		return fn(st)
	})
	if err == nil {
		s.queueS3Deletes(did, st.s3Deletes)
	}
	return err
}

// spaceReads returns the space store for a request that only reads. Its queries
// end when the client leaves.
func (s *Server) spaceReads(ctx context.Context, did string) *spaceStore {
	return s.spaceStore(s.db.Client().WithContext(ctx), did)
}

// readAll is db.ReadAll, in the store's transaction if it has one.
func (st *spaceStore) readAll(q *sqliteread.Query, args ...any) (*sqliteread.Rows, error) {
	return db.NewDB(st.db).ReadAll(st.db.Statement.Context, q, args...)
}

func notFound(err error) bool { return errors.Is(err, gorm.ErrRecordNotFound) }

func (st *spaceStore) getSpace(uri string) (*models.Space, error) {
	var row models.Space
	err := st.db.Where("did = ? AND uri = ?", st.did, uri).Take(&row).Error
	if notFound(err) {
		return nil, nil
	}
	return &row, err
}

func (st *spaceStore) getSpacePolicy(uri string) (*spacePolicy, error) {
	var row models.SpacePolicy
	err := st.db.Where("did = ? AND uri = ?", st.did, uri).Take(&row).Error
	if notFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseStoredPolicy(row.PolicyJson)
}

// getActiveSpacePolicy returns the policy of a live space, or SpaceNotFound.
func (st *spaceStore) getActiveSpacePolicy(uri string) (*spacePolicy, error) {
	sp, err := st.getSpace(uri)
	if err != nil {
		return nil, err
	}
	policy, err := st.getSpacePolicy(uri)
	if err != nil {
		return nil, err
	}
	if sp == nil || sp.DeletedAt != nil || policy == nil {
		return nil, errSpaceNotFound()
	}
	return policy, nil
}

func (st *spaceStore) ensureSpace(ref space.Ref) error {
	uri := ref.String()
	row := models.Space{Did: st.did, Uri: uri, Authority: ref.Authority, Type: ref.Type, CreatedAt: nowISO()}
	if err := st.db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "did"}, {Name: "uri"}},
		DoUpdates: clause.Assignments(map[string]any{"deleted_at": nil}),
	}).Create(&row).Error; err != nil {
		return err
	}
	return st.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&models.SpaceRepo{Did: st.did, Space: uri}).Error
}

// createSpace creates a governed space with its policy, or replaces the policy
// of one that exists.
func (st *spaceStore) createSpace(ref space.Ref, policy *spacePolicy) error {
	if err := st.ensureSpace(ref); err != nil {
		return err
	}
	return st.putSpacePolicy(ref.String(), policy)
}

func (st *spaceStore) putSpacePolicy(uri string, policy *spacePolicy) error {
	j, err := policy.marshal()
	if err != nil {
		return err
	}
	return st.db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "did"}, {Name: "uri"}},
		DoUpdates: clause.AssignmentColumns([]string{"policy_json"}),
	}).Create(&models.SpacePolicy{Did: st.did, Uri: uri, PolicyJson: j}).Error
}

// byBytes is a text column ordered and compared by its bytes, as SQLite does.
// Postgres otherwise goes by the locale the database was created with, and
// en_US sorts punctuation and case differently. Revs and CIDs, of one case and
// without punctuation, sort the same either way.
func (st *spaceStore) byBytes(column string) string { return byBytes(column, st.isPostgres()) }

func byBytes(column string, postgres bool) string {
	if postgres {
		return column + ` COLLATE "C"`
	}
	return column
}

func (st *spaceStore) isPostgres() bool { return st.db.Dialector.Name() == "postgres" }

// listedSpace is a space the account holds a repo in or governs, with the
// state of its repo in it. SpaceRev is the latest revision in the space's
// writer set, which is only kept for the spaces the account governs.
type listedSpace struct {
	Uri      string
	RepoRev  *string
	SetHash  []byte
	SpaceRev *string
}

func (st *spaceStore) listSpaces(limit int, cursor, typ, authority string) ([]listedSpace, error) {
	q := st.db.Table("spaces AS s").
		Select("s.uri AS uri, r.rev AS repo_rev, r.set_hash AS set_hash, "+
			"(SELECT MAX(w.space_rev) FROM space_writers w WHERE w.did = s.did AND w.space = s.uri) AS space_rev").
		Joins("LEFT JOIN space_repos r ON r.did = s.did AND r.space = s.uri").
		Where("s.did = ? AND s.deleted_at IS NULL", st.did).Order(st.byBytes("s.uri") + " asc").Limit(limit)
	if authority != "" {
		q = q.Where("s.authority = ?", authority)
	}
	if typ != "" {
		q = q.Where("s.type = ?", typ)
	}
	if cursor != "" {
		q = q.Where(st.byBytes("s.uri")+" > ?", cursor)
	}
	var rows []listedSpace
	qerr := q.Scan(&rows).Error
	return rows, qerr
}

func (st *spaceStore) getRepoState(uri string) (*models.SpaceRepo, error) {
	rows, err := st.readAll(spaceRepoQuery, st.did, uri)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, nil
	}
	return &models.SpaceRepo{Did: st.did, Space: uri, SetHash: bytes.Clone(rows.Bytes()), Rev: rows.StringPtr()}, nil
}

var spaceRepoQuery = sqliteread.NewQuery("SELECT set_hash, rev FROM space_repos WHERE did = ? AND space = ?")

// spaceRecordQuery has the CID and the value of one record.
var spaceRecordQuery = sqliteread.NewQuery("SELECT cid, value FROM space_records WHERE did = ? AND uri = ?")

func (st *spaceStore) getRecordCid(uri string) (*cbor.CID, error) {
	var rec models.SpaceRecord
	err := st.db.Select("cid").Where("did = ? AND uri = ?", st.did, uri).Take(&rec).Error
	if notFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c, err := cbor.ParseCIDString(rec.Cid)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// readPage reads a page of at most limit rows. 1,000 large records are too much
// for one answer, so then it reads half as many until they aren't. It returns
// the limit it got to. A page with as many rows may not be the last.
func readPage(limit int, read func(limit int) (*sqliteread.Rows, error)) (*sqliteread.Rows, int, error) {
	for {
		rows, err := read(limit)
		if limit <= 1 || !errors.Is(err, sqliteread.ErrTooLarge) {
			return rows, limit, err
		}
		limit /= 2
	}
}

// listRecords pages a repo's records, newest rkey first: the uri, collection,
// rkey, CID and value of each. With excludeValues the values are NULL, and not
// read.
//
// The records of a collection are a range of URIs, as in the reference. With a
// condition on the column it would go through those of the others as well: the
// index is for the space.
func (st *spaceStore) listRecords(uri string, limit int, cursor string, collection string, excludeValues bool) (*sqliteread.Rows, error) {
	which := spaceRecordsQuery{postgres: st.isPostgres(), noValues: excludeValues, collection: collection != "", after: cursor != ""}
	args := []any{st.did, uri}
	if which.collection {
		// '0' comes after '/'.
		in := uri + "/" + st.did + "/" + collection
		end := in + "0"
		if which.after && cursor < end {
			end = cursor
		}
		args, which.after = append(args, in+"/", end), false
	} else if which.after {
		args = append(args, cursor)
	}
	return st.readAll(spaceRecordsQueries[which], append(args, limit)...)
}

// spaceRecordsQuery is which of listRecords' queries it is.
type spaceRecordsQuery struct{ postgres, noValues, collection, after bool }

var spaceRecordsQueries = func() map[spaceRecordsQuery]*sqliteread.Query {
	m := map[spaceRecordsQuery]*sqliteread.Query{}
	for i := range 16 {
		which := spaceRecordsQuery{i&1 != 0, i&2 != 0, i&4 != 0, i&8 != 0}
		if which.collection && which.after {
			continue // the cursor is the end of the range
		}
		uri, value := byBytes("uri", which.postgres), "value"
		if which.noValues {
			value = "NULL"
		}
		q := "SELECT uri, collection, rkey, cid, " + value + " FROM space_records WHERE did = ? AND space = ?"
		if which.collection {
			q += " AND " + uri + " > ? AND " + uri + " < ?"
		}
		if which.after {
			q += " AND " + uri + " < ?"
		}
		m[which] = sqliteread.NewQuery(q + " ORDER BY " + uri + " DESC LIMIT ?")
	}
	return m
}()

// listCollections returns the collections this account has records in, in a
// space.
func (st *spaceStore) listCollections(uri string) ([]string, error) {
	var cols []string
	qerr := st.db.Model(&models.SpaceRecord{}).Where("did = ? AND space = ?", st.did, uri).Distinct().Pluck("collection", &cols).Error
	return cols, qerr
}

// listRepoOps pages the oplog: the rev, index, collection, rkey, CID, previous
// CID and value of each op. A delete has no CID, and a create no previous one.
// Joining on the op's CID as well as its uri leaves out the values of ops a
// later one superseded. With excludeValues they are all NULL, and not read.
func (st *spaceStore) listRepoOps(uri string, limit int, since string, cursorRev string, cursorIdx int, hasCursor, excludeValues bool) (*sqliteread.Rows, error) {
	// The page begins after the later of the two.
	if since != "" && (!hasCursor || cursorRev <= since) {
		cursorRev, cursorIdx, hasCursor = since, math.MaxInt32, true
	}
	which := spaceOpsQuery{noValues: excludeValues, after: hasCursor}
	args := []any{st.did, uri}
	if which.after {
		args = append(args, cursorRev, cursorIdx)
	}
	return st.readAll(spaceOpsQueries[which], append(args, limit)...)
}

// spaceOpsQuery is which of listRepoOps' queries it is.
type spaceOpsQuery struct{ noValues, after bool }

var spaceOpsQueries = func() map[spaceOpsQuery]*sqliteread.Query {
	m := map[spaceOpsQuery]*sqliteread.Query{}
	for i := range 4 {
		which := spaceOpsQuery{i&1 != 0, i&2 != 0}
		value, join := "r.value", " LEFT JOIN space_records r ON r.uri = o.uri AND r.cid = o.cid AND r.did = o.did"
		if which.noValues {
			value, join = "NULL", ""
		}
		q := "SELECT o.rev, o.idx, o.collection, o.rkey, o.cid, o.prev, " + value + " FROM space_record_oplogs o" + join + " WHERE o.did = ? AND o.space = ?"
		if which.after {
			// Written with OR, SQLite would read the operations before these too, or
			// sort all after them.
			q += " AND (o.rev, o.idx) > (?, ?)"
		}
		m[which] = sqliteread.NewQuery(q + " ORDER BY o.rev, o.idx LIMIT ?")
	}
	return m
}()

func (st *spaceStore) hasRecord(uri string) (bool, error) {
	var n int64
	err := st.db.Model(&models.SpaceRecord{}).Where("did = ? AND uri = ?", st.did, uri).Count(&n).Error
	return n > 0, err
}

func (st *spaceStore) getMember(uri, member string) (*models.MemberspaceMember, error) {
	var row models.MemberspaceMember
	err := st.db.Where("did = ? AND space = ? AND member_did = ?", st.did, uri, member).Take(&row).Error
	if notFound(err) {
		return nil, nil
	}
	return &row, err
}

func (st *spaceStore) putMember(uri, member string, read, write bool) error {
	return st.db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&models.MemberspaceMember{Did: st.did, Space: uri, MemberDid: member, Read: read, Write: write}).Error
}

// removeMember reports whether the DID was a member.
func (st *spaceStore) removeMember(uri, member string) (bool, error) {
	res := st.db.Where("did = ? AND space = ? AND member_did = ?", st.did, uri, member).Delete(&models.MemberspaceMember{})
	return res.RowsAffected > 0, res.Error
}

func (st *spaceStore) removeAllMembers(uri string) error {
	return st.db.Where("did = ? AND space = ?", st.did, uri).Delete(&models.MemberspaceMember{}).Error
}

// listMembers pages the member list. A limit of 0 lists every member.
func (st *spaceStore) listMembers(uri string, limit int, cursor string) ([]models.MemberspaceMember, error) {
	q := st.db.Where("did = ? AND space = ?", st.did, uri).Order(st.byBytes("member_did") + " asc")
	if limit > 0 {
		q = q.Limit(limit)
	}
	if cursor != "" {
		q = q.Where(st.byBytes("member_did")+" > ?", cursor)
	}
	var rows []models.MemberspaceMember
	qerr := q.Find(&rows).Error
	return rows, qerr
}

// spaceWrite is a prepared space write.
type spaceWrite struct {
	Action     string // create, update, delete
	Collection string
	Rkey       string
	Uri        string
	Record     *space.SerializedRecord
	Status     string // validationStatus, empty when not validated
	Blobs      []lexdata.Blob
}

type spaceCommit struct {
	Rev     string
	SetHash []byte
}

// applyWrites applies a batch as one commit sharing a single rev. Each write
// sees the ones before it. It returns nil for an empty batch.
func (st *spaceStore) applyWrites(ref space.Ref, writes []spaceWrite) (*spaceCommit, error) {
	if len(writes) == 0 {
		return nil, nil
	}
	if err := st.ensureRepo(ref); err != nil {
		return nil, err
	}
	uri := ref.String()
	state, err := st.getRepoState(uri)
	if err != nil {
		return nil, err
	}
	var setHash []byte
	prevRev := ""
	if state != nil {
		setHash = state.SetHash
		if state.Rev != nil {
			prevRev = *state.Rev
		}
	}
	repo, err := space.RepoCommitFromState(setHash)
	if err != nil {
		return nil, err
	}
	rev := nextTID(prevRev)
	var ops []models.SpaceRecordOplog
	var dropped []string
	keep := make(map[string]bool)
	for _, w := range writes {
		prev, err := st.getRecordCid(w.Uri)
		if err != nil {
			return nil, err
		}
		if prev != nil {
			old, err := st.recordBlobs(w.Uri)
			if err != nil {
				return nil, err
			}
			dropped = append(dropped, old...)
		}
		var cur *cbor.CID
		switch w.Action {
		case "delete":
			if prev == nil {
				return nil, errInvalid("RecordNotFound", "Record not found: %s/%s", w.Collection, w.Rkey)
			}
			if err := st.db.Where("did = ? AND uri = ?", st.did, w.Uri).Delete(&models.SpaceRecord{}).Error; err != nil {
				return nil, err
			}
			if err := st.db.Where("record_uri = ?", w.Uri).Delete(&models.SpaceRecordBlob{}).Error; err != nil {
				return nil, err
			}
		default:
			if w.Action == "create" && prev != nil {
				return nil, errInvalid("RecordAlreadyExists", "Record already exists: %s/%s", w.Collection, w.Rkey)
			}
			if w.Action == "update" && prev == nil {
				return nil, errInvalid("RecordNotFound", "Record not found: %s/%s", w.Collection, w.Rkey)
			}
			row := models.SpaceRecord{
				Uri: w.Uri, Did: st.did, Space: uri, Collection: w.Collection, Rkey: w.Rkey,
				Cid: w.Record.Cid.String(), Value: w.Record.Bytes, RepoRev: rev, IndexedAt: nowISO(),
			}
			if err := st.db.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "uri"}},
				DoUpdates: clause.AssignmentColumns([]string{"cid", "value", "repo_rev", "indexed_at"}),
			}).Create(&row).Error; err != nil {
				return nil, err
			}
			c := w.Record.Cid
			cur = &c
			if err := st.setRecordBlobs(uri, w.Uri, w.Blobs); err != nil {
				return nil, err
			}
			for _, b := range w.Blobs {
				keep[b.Ref.String()] = true
			}
		}
		repo.ApplyOp(space.RepoOp{Collection: w.Collection, Rkey: w.Rkey, Cid: cur, Prev: prev})
		op := models.SpaceRecordOplog{Did: st.did, Space: uri, Rev: rev, Idx: len(ops), Action: w.Action, Uri: w.Uri, Collection: w.Collection, Rkey: w.Rkey}
		if cur != nil {
			s := cur.String()
			op.Cid = &s
		}
		if prev != nil {
			s := prev.String()
			op.Prev = &s
		}
		ops = append(ops, op)
	}
	state2 := repo.SetHash.State()
	if err := st.db.Model(&models.SpaceRepo{}).Where("did = ? AND space = ?", st.did, uri).Updates(map[string]any{"set_hash": state2, "rev": rev}).Error; err != nil {
		return nil, err
	}
	if err := st.db.Create(&ops).Error; err != nil {
		return nil, err
	}
	if err := st.claimBlobs(writes); err != nil {
		return nil, err
	}
	// Preserve uploads even when a later write in the batch removes the link.
	dropped = slices.DeleteFunc(dropped, func(c string) bool { return keep[c] })
	if err := st.gcBlobs(dropped); err != nil {
		return nil, err
	}
	return &spaceCommit{Rev: rev, SetHash: state2}, nil
}

// ensureRepo makes sure this account has a repo in a space. A write to another
// authority's space creates the repo without checking that the space exists.
// The authority's own spaces must already exist: a write must neither conjure
// an ungoverned space nor revive a deleted one, which would end its
// SpaceDeleted answers and pending deletion notices.
func (st *spaceStore) ensureRepo(ref space.Ref) error {
	if ref.Authority == st.did {
		sp, err := st.getSpace(ref.String())
		if err != nil {
			return err
		}
		if sp == nil || sp.DeletedAt != nil {
			return errSpaceNotFound()
		}
	}
	return st.ensureSpace(ref)
}

// setRecordBlobs replaces the blobs a space record references.
func (st *spaceStore) setRecordBlobs(uri, recordURI string, blobs []lexdata.Blob) error {
	if err := st.db.Where("record_uri = ?", recordURI).Delete(&models.SpaceRecordBlob{}).Error; err != nil {
		return err
	}
	for _, b := range blobs {
		if err := st.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&models.SpaceRecordBlob{Did: st.did, BlobCid: b.Ref.String(), RecordUri: recordURI, Space: uri}).Error; err != nil {
			return err
		}
	}
	return nil
}

// deleteSpace deletes a governed space along with this account's own repo in
// it. The space row stays as a tombstone.
func (st *spaceStore) deleteSpace(uri string) error {
	if err := st.db.Model(&models.Space{}).Where("did = ? AND uri = ?", st.did, uri).Update("deleted_at", nowISO()).Error; err != nil {
		return err
	}
	blobCids, err := st.dropSpaceBlobRefs(uri, nil)
	if err != nil {
		return err
	}
	if err := st.db.Where("did = ? AND uri = ?", st.did, uri).Delete(&models.SpacePolicy{}).Error; err != nil {
		return err
	}
	for _, m := range []any{&models.MemberspaceMember{}, &models.SpaceWriter{}, &models.SpaceNotifyRegistration{}, &models.SpaceRecord{}, &models.SpaceRecordOplog{}, &models.SpaceRepo{}} {
		if err := st.db.Where("did = ? AND space = ?", st.did, uri).Delete(m).Error; err != nil {
			return err
		}
	}
	return st.gcBlobs(blobCids)
}

// dropSpaceBlobRefs removes the blob references of this account's records in a
// space, leaving those in the keep collections, and returns the blobs that
// were referenced, for the caller to collect once the records are gone. It gives
// the references no account: SQLite would go through all of the account's.
func (st *spaceStore) dropSpaceBlobRefs(uri string, keep []string) ([]string, error) {
	where := "record_uri IN (SELECT uri FROM space_records WHERE did = ? AND space = ?"
	args := []any{st.did, uri}
	if len(keep) > 0 {
		where += " AND collection NOT IN ?"
		args = append(args, keep)
	}
	where += ")"
	var cids []string
	if err := st.db.Raw("SELECT DISTINCT blob_cid FROM space_record_blobs WHERE "+where, args...).Scan(&cids).Error; err != nil {
		return nil, err
	}
	return cids, st.db.Exec("DELETE FROM space_record_blobs WHERE "+where, args...).Error
}

// buildCommit is the repo's current commit. Nil when the repo has never been
// written to.
func buildCommit(ref space.Ref, repo string, state *models.SpaceRepo) (*space.Commit, error) {
	if state == nil || state.SetHash == nil || state.Rev == nil {
		return nil, nil
	}
	rc, err := space.RepoCommitFromState(state.SetHash)
	if err != nil {
		return nil, err
	}
	c := rc.ToCommit(space.CommitCtx{Space: ref.String(), Repo: repo, Rev: *state.Rev})
	return &c, nil
}
