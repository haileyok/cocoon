package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/recentblocks"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// A later version keeps an account's last blocks in one row of recent_blocks. This one
// reads such rows, writes none, and moves their blocks to blocks, where every version finds
// them. So one can go back to it from the later version, and from it to any older one.
//
// Whoever is to change a repo first moves the row's blocks, with the repo locked. All that
// comes after that is as if there had never been a row. The others are moved in the
// background: see unpackRoutine. Blocks only ever move from the row to blocks. So who has
// read the row together with its first look into blocks, in one statement, finds what it
// needs either in that row or in blocks later on.

var (
	recentRowQuery   = sqliteread.NewQuery("SELECT root, data, (SELECT root FROM repos WHERE did = ?) FROM recent_blocks WHERE did = ?")
	recentPlaceQuery = sqliteread.NewQuery("SELECT 1 FROM blocks WHERE did = ? AND rev > ? LIMIT 1")
)

// recentBlocks returns what did's row has.
func (s *Server) recentBlocks(ctx context.Context, did string) (recentblocks.Row, error) {
	var row models.RecentBlocks
	if err := s.db.Raw(ctx, "SELECT root, data FROM recent_blocks WHERE did = ? AND "+recentblocks.Current, nil, did).Scan(&row).Error; err != nil || row.Data == nil {
		return recentblocks.Row{}, err
	}
	return recentblocks.Decode(row.Root, row.Data)
}

// countRecentBlocks returns how many blocks only did's row had, and blocks hadn't, when
// root and data were read there.
func (s *Server) countRecentBlocks(ctx context.Context, did string, root, data []byte) (int64, error) {
	row, err := recentblocks.Decode(root, data)
	if err != nil {
		return 0, err
	}
	cids := map[cbor.CID]bool{} // a record can be a tree node too
	for _, e := range row.Entries {
		cids[e.CID] = true
	}
	held, err := newBlockReader(ctx, s.db, did).stored(slices.Collect(maps.Keys(cids)))
	if err != nil || len(held) == 0 {
		return int64(len(cids)), err
	}
	// If the row has been moved meanwhile, held says nothing. There is hardly ever a
	// block in both places.
	var same bool
	if err := s.db.Raw(ctx, "SELECT EXISTS (SELECT 1 FROM recent_blocks WHERE did = ? AND root = ?)", nil, did, root).Scan(&same).Error; err != nil || !same {
		return int64(len(cids)), err
	}
	return int64(len(cids) - len(held)), nil
}

// checkAfter looks whether the rule of recentblocks.Row.After holds for did's row. If it
// doesn't, the log says so: the repo is whole, but getRepo with since may have left blocks
// out. The error is the database's.
func (s *Server) checkAfter(ctx context.Context, d *db.DB, did string, row recentblocks.Row) error {
	if row.After == "" {
		return nil
	}
	var newer []string
	if err := d.Raw(ctx, "SELECT rev FROM blocks WHERE did = ? AND rev > ? ORDER BY rev DESC LIMIT 1", nil, did, row.After).Scan(&newer).Error; err != nil {
		return err
	}
	if len(newer) > 0 {
		s.logger.Error("the row of an account's last blocks said that it had all of them since a rev, and it hadn't. Whoever asked for its repo since that rev or a later one can lack blocks",
			"did", did, "since", row.After, "newest_elsewhere", newer[0])
	}
	return nil
}

// unpackRecentBlocks moves the blocks of did's row to blocks, if it has one. If the row is
// damaged, it makes the repo a new commit instead, or else the error is
// recentblocks.ErrDamaged. The caller holds the repo's write lock.
func (s *Server) unpackRecentBlocks(ctx context.Context, d *db.DB, did string) error {
	if s.noRecentBlocks.Load() {
		return nil
	}
	found, err := readAheadOfUnpacking(ctx, d, did)
	if err != nil {
		return err
	}
	if found {
		err = d.Transaction(ctx, func(tx *db.DB) error { return s.unpackRow(ctx, tx, did) })
	} else {
		err = headStored(ctx, d, did)
	}
	if errors.Is(err, recentblocks.ErrDamaged) {
		if rebuildErr := s.rebuildRepo(ctx, did, err); rebuildErr != nil {
			return fmt.Errorf("%w; making a new commit of the records: %w", err, rebuildErr)
		}
		return nil
	}
	return err
}

// readAheadOfUnpacking tells whether did has a row, and reads the pages that moving its
// blocks needs, so that others don't wait for the disk meanwhile.
func readAheadOfUnpacking(ctx context.Context, d *db.DB, did string) (found bool, err error) {
	r := newBlockReader(ctx, d, did)
	var cids []cbor.CID
	var oldest string
	if err := r.query(recentRowQuery, func(rows *sqliteread.Rows) error {
		found = true
		row, _ := recentblocks.Decode(rows.Bytes(), rows.Bytes())
		for i, e := range row.Entries {
			if i == 0 {
				oldest = strings.Clone(e.Rev)
			}
			cids = append(cids, e.CID)
		}
		return nil
	}, did, did); err != nil || !found || !r.sqlite() {
		return found, err
	}
	// Nothing that is read here is used, so it may fail.
	none := func(*sqliteread.Rows) error { return nil }
	_ = r.lookUp(prefetchBlockQueries, cids, none)
	_ = r.query(recentPlaceQuery, none, did, oldest)
	return true, nil
}

// headStored returns recentblocks.ErrDamaged if neither did's row nor blocks has the commit
// at the repo's head. Then the row is damaged where it says whose it is or of which head,
// so everybody takes it for an old one, or it has been removed as such. Nobody has lost a
// record by that: see rebuildRepo. Whoever finds no row and misses a block asks this.
func headStored(ctx context.Context, d *db.DB, did string) error {
	var lost string
	if err := d.Raw(ctx, "SELECT did FROM repos WHERE did = ? AND "+headLost, nil, did).Scan(&lost).Error; err != nil || lost == "" {
		return err
	}
	return fmt.Errorf("%w: it isn't known as the one of the repo's head, which isn't stored elsewhere", recentblocks.ErrDamaged)
}

const headLost = "COALESCE(length(repos.root), 0) > 0" +
	" AND NOT EXISTS (SELECT 1 FROM blocks WHERE blocks.did = repos.did AND blocks.cid = repos.root)" +
	" AND NOT EXISTS (SELECT 1 FROM recent_blocks WHERE " + recentblocks.Current + " AND recent_blocks.did = repos.did AND length(recent_blocks.data) > 0)"

// headsLost returns the accounts of which headStored would say so. It looks at all of them,
// so it takes some minutes for 100,000.
func headsLost(ctx context.Context, d *db.DB) (dids []string, err error) {
	for last := ""; ; {
		var repos []struct {
			Did  string
			Lost bool
		}
		if err := d.Raw(ctx, "SELECT did, "+headLost+" AS lost FROM repos WHERE did > ? ORDER BY did LIMIT ?", nil, last, unpackPage).Scan(&repos).Error; err != nil || len(repos) == 0 {
			return dids, err
		}
		for _, r := range repos {
			if last = r.Did; r.Lost {
				dids = append(dids, r.Did)
			}
		}
	}
}

// errNobodysRow is an error of unpackRow, together with why it can't read the row.
var errNobodysRow = errors.New("no account has the DID of the row")

// A misnamedRow is the error of unpackRow for a row whose DID no account has, but whose
// commit is of another one. See unpackMisnamed.
type misnamedRow struct{ owner string }

func (e misnamedRow) Error() string { return "the row's commit is of " + e.owner }

// unpackRow moves the blocks of did's row to blocks and removes the row, in tx. A row that
// isn't of a repo's head only goes: what is right is in blocks. The error is
// recentblocks.ErrDamaged if the row can't be read, or recentblocks.ErrVersion.
func (s *Server) unpackRow(ctx context.Context, tx *db.DB, did string) error {
	return s.unpackRowOf(ctx, tx, did, did)
}

// unpackMisnamed does what unpackRow does for a row that has a damaged DID instead of its
// owner's. It takes the write lock of the owner's repo. A write there that found no row
// makes a new commit, and would fail if the blocks came between its reading and writing.
func (s *Server) unpackMisnamed(ctx context.Context, d *db.DB, rowDID, owner string) error {
	unlock, err := s.waitForRepoWrite(ctx, owner)
	if err != nil {
		return err
	}
	defer unlock()
	s.logger.Warn("the row of an account's last blocks had another DID than its commit", "did", owner, "row_did", rowDID)
	return d.Transaction(ctx, func(tx *db.DB) error { return s.unpackRowOf(ctx, tx, rowDID, owner) })
}

func (s *Server) unpackRowOf(ctx context.Context, tx *db.DB, rowDID, did string) error {
	var row models.RecentBlocks
	if err := tx.Raw(ctx, "DELETE FROM recent_blocks WHERE did = ? RETURNING did, root, data", nil, rowDID).Scan(&row).Error; err != nil || row.Did == "" {
		return err
	}
	var repo models.Repo
	if err := tx.Raw(ctx, "SELECT did, root FROM repos WHERE did = ?", nil, did).Scan(&repo).Error; err != nil {
		return err
	}
	if repo.Did == "" || did != rowDID {
		// An older version has deleted the account, or the row's DID is damaged. The commit
		// in the row has it too. If it isn't did's any more, it stays.
		owner, err := rowOwner(row)
		if err != nil {
			return fmt.Errorf("%w: %w", errNobodysRow, err)
		}
		if owner != did {
			return misnamedRow{owner}
		}
	}
	if string(repo.Root) != string(row.Root) {
		err := headStored(ctx, tx, did)
		if !errors.Is(err, recentblocks.ErrDamaged) {
			return err
		}
		s.logger.Warn("the row of an account's last blocks names another commit than the repo's last one, which isn't stored elsewhere", "did", did)
	}
	// The blocks themselves say of which commit they are, too.
	content, err := recentblocks.Decode(repo.Root, row.Data)
	entries := content.Entries
	if err == nil {
		err = recentblocks.Check(entries)
	}
	if err == nil {
		err = s.checkAfter(ctx, tx, did, content)
	}
	if err != nil {
		return err
	}

	held := map[cbor.CID]bool{}
	var cids [][]byte
	for _, e := range entries {
		cids = append(cids, e.CID.Bytes())
	}
	var stored []models.Block
	if err := tx.Raw(ctx, "SELECT cid FROM blocks WHERE did = ? AND cid IN ?", nil, did, cids).Scan(&stored).Error; err != nil {
		return err
	}
	for _, b := range stored {
		c, err := cbor.ParseCIDBytes(b.Cid)
		if err != nil {
			return err
		}
		held[c] = true
	}
	var fresh, again []recentblocks.Entry
	for _, e := range entries {
		if held[e.CID] {
			again = append(again, e)
		} else {
			held[e.CID], fresh = true, append(fresh, e)
		}
	}
	exec := execIn(ctx, tx)
	if _, err := insertRows(exec, "blocks (did, cid, rev, value)", "(?, ?, ?, ?)", "", len(fresh), func(i int) []any {
		return []any{did, fresh[i].CID.Bytes(), fresh[i].Rev, fresh[i].Data}
	}); err != nil {
		return err
	}
	for _, e := range again {
		// A record that is a tree node too: now the block has both links. If an older
		// version had left the node behind, that is one too many, and it stays behind.
		if _, err := exec("UPDATE blocks SET rev = ? WHERE did = ? AND cid = ? AND COALESCE(rev, '') < ?", e.Rev, did, e.CID.Bytes(), e.Rev); err != nil {
			return err
		}
		if _, err := exec("INSERT INTO repeated_records (did, cid, links) VALUES (?, ?, 2) ON CONFLICT (did, cid) DO UPDATE SET links = repeated_records.links + 1", did, e.CID.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

// rowOwner returns whose row it is by the commit in it, whatever its DID says.
func rowOwner(row models.RecentBlocks) (string, error) {
	content, err := recentblocks.Decode(row.Root, row.Data)
	if err != nil {
		return "", err
	}
	commit, err := repocore.DecodeCommit(content.Entries[len(content.Entries)-1].Data)
	if err != nil {
		return "", fmt.Errorf("%w: its commit can't be read: %w", recentblocks.ErrDamaged, err)
	}
	return commit.DID, nil
}

// rebuildRepo gives a repo whose last commit and tree can't be read a new commit of the
// same records, which are in a table of their own. why says what is wrong. Relays get a
// #sync. The caller holds the repo's write lock.
//
// While an import isn't finished, the records can be those of either repo or of both. It
// has to be repeated then.
func (s *Server) rebuildRepo(ctx context.Context, did string, why error) error {
	acct, err := s.storedAccount(ctx, did)
	if err != nil {
		return err
	}
	var importing int64
	if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM unfinished_imports WHERE did = ? AND NOT switched", nil, did).Scan(&importing).Error; err != nil {
		return err
	}
	if importing > 0 {
		return errRepoUnsettled
	}
	var records []models.Record
	if err := s.db.Raw(ctx, "SELECT nsid, rkey, cid FROM records WHERE did = ? ORDER BY nsid, rkey", nil, did).Scan(&records).Error; err != nil {
		return fmt.Errorf("reading the records: %w", err)
	}
	stored := map[cbor.CID]bool{}
	rows := &repoRows{s: s, ctx: ctx, did: did}
	if err := rows.eachBlock(func(raw []byte) {
		if c, err := cbor.ParseCIDBytes(raw); err == nil {
			stored[c] = true
		}
	}); err != nil {
		return err
	}
	bs := recording_blockstore.New(mst.NewMemBlockStore())
	var leaves []repocore.Leaf
	var lost []models.Record
	for _, r := range records {
		c, err := cbor.ParseCIDString(r.Cid)
		if err != nil {
			return fmt.Errorf("the record %s/%s has no CID: %w", r.Nsid, r.Rkey, err)
		}
		leaves = append(leaves, repocore.Leaf{Key: r.Nsid + "/" + r.Rkey, Value: c})
		if !stored[c] {
			stored[c], lost = true, append(lost, r)
		}
	}
	tree, err := repocore.RebuildTree(bs, leaves)
	if err != nil {
		return err
	}
	r := &openedRepo{did: did, tree: tree, clock: repocore.ClockFor(acct.Repo.Rev)}
	head, rev, err := commitRepo(bs, r, acct.Repo.SigningKey)
	if err != nil {
		return err
	}
	if isValidRev(acct.Repo.Rev) && rev <= acct.Repo.Rev {
		return fmt.Errorf("the revision cannot advance beyond %s", acct.Repo.Rev)
	}
	commit, err := bs.GetBlock(head)
	if err != nil {
		return err
	}
	var blocks []models.Block
	for _, b := range bs.GetWriteLog() {
		if !stored[b.CID] {
			blocks = append(blocks, models.Block{Did: did, Cid: b.CID.Bytes(), Rev: rev, Value: b.Data})
		}
	}
	for _, r := range lost {
		var row models.Record
		if err := s.db.Raw(ctx, "SELECT value FROM records WHERE did = ? AND nsid = ? AND rkey = ?", nil, did, r.Nsid, r.Rkey).Scan(&row).Error; err != nil {
			return err
		}
		c, err := cbor.ParseCIDString(r.Cid)
		if err != nil || c != cbor.ComputeCID(c.Codec(), row.Value) {
			return fmt.Errorf("the record %s/%s isn't stored as %s names it", r.Nsid, r.Rkey, r.Cid)
		}
		blocks = append(blocks, models.Block{Did: did, Cid: c.Bytes(), Rev: rev, Value: row.Value})
	}

	write := func(tx *db.DB) error {
		exec := execIn(ctx, tx)
		// What since can tell from an earlier rev is gone with the row. The next
		// write reads the whole tree, as the rev isn't the checked one.
		n, err := exec("UPDATE repos SET root = ?, rev = ?, written_rev = ?, since_floor = ? WHERE did = ? AND root = ?", head.Bytes(), rev, rev, rev, did, acct.Repo.Root)
		if err == nil && n != 1 {
			err = errRepairConflict // before the blocks: another process may have stored the same
		}
		if err != nil {
			return err
		}
		if _, err := insertRows(exec, "blocks (did, cid, rev, value)", "(?, ?, ?, ?)", "", len(blocks), func(i int) []any {
			return []any{did, blocks[i].Cid, blocks[i].Rev, blocks[i].Value}
		}); err != nil {
			return err
		}
		_, err = exec("DELETE FROM recent_blocks WHERE did = ?", did)
		return err
	}
	if acct.Active() && !acct.TakenDown() {
		repair := repoRepair{repo: r, head: head, rev: rev, commit: commit}
		var event *firehose.Event
		if event, err = repair.syncEvent(); err == nil {
			err = s.evtpersister.persistWith(ctx, write, event)
		}
	} else {
		err = s.db.Transaction(ctx, write)
	}
	if err != nil {
		return err
	}
	s.logger.Warn("the last blocks of a repo were damaged; it has a new commit with all its records", "did", did, "error", why,
		"old_rev", acct.Repo.Rev, "new_rev", rev, "records", len(records), "blocks_made_anew", len(blocks))
	return nil
}

// unpackRoutine moves the blocks of all rows, once. Afterwards any older version can be
// started, and the log says so.
func (s *Server) unpackRoutine(ctx context.Context) {
	left, err := s.unpackAll(ctx, false)
	if err == nil && left == 0 {
		s.noRecentBlocks.Store(true) // this version writes none
	} else if err != nil && ctx.Err() == nil {
		s.logger.Error("moving the accounts' last blocks to where older versions look for them stopped; don't start an older version now. The next start goes on", "error", err)
	}
}

const (
	// unpackPage is how many accounts unpackAll reads ahead together, and moves in one
	// transaction at most.
	unpackPage = 100
	// unpackReport is how often it says how many are left.
	unpackReport = time.Minute
)

// unpackAll returns how many accounts still have a row that an older version would miss.
// Unless alone is set, it leaves the disk and the write lock to others for half of the time.
func (s *Server) unpackAll(ctx context.Context, alone bool) (left int64, err error) {
	// It logs what it does, but not each query that a slow disk takes long for.
	d := db.NewDB(s.db.Client().Session(&gorm.Session{Logger: gormlogger.Discard}))
	count := func() (n int64, err error) {
		err = d.Raw(ctx, "SELECT COUNT(*) FROM recent_blocks", nil).Scan(&n).Error
		return n, err
	}
	if left, err = count(); err != nil || left == 0 {
		return left, err
	}
	all, began, reported := left, time.Now(), time.Now()
	var later []string   // accounts whose row only a later version can read
	var nobodys []string // rows that can't be read, and whose DID no account has
	s.logger.Info("a later version has kept the last blocks of accounts where older versions don't look. Moving them; don't start an older version before this is done", "accounts", all)
	for last := ""; ; {
		var dids []string
		if err := d.Raw(ctx, "SELECT did FROM recent_blocks WHERE did > ? ORDER BY did LIMIT ?", nil, last, unpackPage).Scan(&dids).Error; err != nil {
			return left, err
		}
		if len(dids) == 0 {
			break
		}
		last = dids[len(dids)-1]
		if pool, ok := s.db.Client().ConnPool.(*db.SQLitePool); ok {
			if err := pool.WaitForCheckpoint(ctx, patientWALPages); err != nil {
				return left, err
			}
		}
		for _, did := range dids {
			start := time.Now()
			if _, err := readAheadOfUnpacking(ctx, d, did); err != nil {
				return left, err
			}
			if alone {
				continue
			}
			select {
			case <-time.After(time.Since(start)):
			case <-ctx.Done():
				return left, ctx.Err()
			}
		}
		more, unread, err := s.unpackSome(ctx, d, dids, alone)
		if err != nil {
			return left, err
		}
		later, nobodys = append(later, more...), append(nobodys, unread...)
		if left -= int64(len(dids)); time.Since(reported) > unpackReport {
			reported = time.Now()
			s.logger.Info("moving the last blocks of accounts to where older versions look for them", "left", max(left, 0), "of", all)
		}
	}
	if left, err = count(); err != nil {
		return left, err
	}
	if len(later) > 0 {
		s.logger.Error("only a later version of cocoon can read the last blocks of some accounts, so they stay where they are. These accounts can't be used until that version has been started again", "accounts", len(later), "first", later[0])
	}
	if len(nobodys) > 0 {
		lost, err := headsLost(ctx, d)
		if err != nil {
			return left, err
		}
		if len(lost) == 0 {
			left = max(left-int64(len(nobodys)), 0)
			s.logger.Warn("some rows of last blocks can't be read, and no account has their DID. No repo needs them, as each has its last commit without them. They stay where they are and don't keep an older version from being started", "rows", len(nobodys), "first", nobodys[0])
		} else {
			s.logger.Error("some rows of last blocks can't be read, and no account has their DID. They can be of the repos that lack their last commit. A write to such a repo makes it a new one, and so does gc-repos --confirm. Do that before an older version is started",
				"rows", len(nobodys), "first", nobodys[0], "repos", len(lost), "dids", lost[:min(len(lost), 10)])
		}
	}
	if left > 0 {
		s.logger.Error("the last blocks of some accounts could not be moved. An older version won't find them", "left", left)
		return left, nil
	}
	s.logger.Info("moved the last blocks of all accounts to where older versions look for them. Any version can be started now", "accounts", all, "duration", time.Since(began).Round(time.Millisecond).String())
	return 0, nil
}

// unpackSome moves the rows of dids, some in each transaction. It needs no locks: a commit
// that is under way has moved its row before it read anything, and an import too. It
// returns those of dids whose rows only a later version can read, and those that it can't
// read and no account has. It leaves both alone.
func (s *Server) unpackSome(ctx context.Context, d *db.DB, dids []string, alone bool) (later, nobodys []string, err error) {
	var damaged []string
	owners := map[string]string{} // by the DID of a misnamed row
	step := func(tx *db.DB, n int) (int64, error) {
		n = min(n, len(dids))
		for _, did := range dids[:n] {
			// In a savepoint, as a row that can't be read has to stay.
			err := tx.Client().WithContext(ctx).Transaction(func(tx *gorm.DB) error { return s.unpackRow(ctx, db.NewDB(tx), did) })
			var misnamed misnamedRow
			switch {
			case errors.As(err, &misnamed):
				owners[did] = misnamed.owner
			case errors.Is(err, errNobodysRow):
				nobodys = append(nobodys, did)
			case errors.Is(err, recentblocks.ErrDamaged):
				damaged = append(damaged, did)
			case errors.Is(err, recentblocks.ErrVersion):
				later = append(later, did)
			case err != nil:
				return 0, fmt.Errorf("%s: %w", did, err)
			}
		}
		dids = dids[n:]
		return int64(n), nil
	}
	if alone {
		err = d.Transaction(ctx, func(tx *db.DB) error {
			_, err := step(tx, len(dids))
			return err
		})
	} else {
		_, err = deleteInSteps(ctx, d, unpackPage, step)
	}
	if err != nil {
		return nil, nil, err
	}
	for did, owner := range owners {
		var misnamed misnamedRow
		switch err := s.unpackMisnamed(ctx, d, did, owner); {
		case errors.Is(err, recentblocks.ErrDamaged):
			nobodys = append(nobodys, did) // though it isn't: unpackAll says whose head is missing
		case errors.As(err, &misnamed):
			s.logger.Warn("an account has been created with the DID of a damaged row, and has a row of its own now. That one stays until the next time", "did", did)
		case err != nil:
			return nil, nil, fmt.Errorf("%s: %w", did, err)
		}
	}
	for _, did := range damaged {
		unlock, err := s.waitForRepoWrite(ctx, did)
		if err != nil {
			return nil, nil, err
		}
		err = s.unpackRecentBlocks(ctx, d, did)
		unlock()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if err != nil {
			s.logger.Error("the last blocks of a repo are damaged and could not be made anew, so writes to it will fail", "did", did, "error", err)
		}
	}
	return later, nobodys, nil
}

// CountRecentBlocks returns how many accounts have blocks where older versions don't look.
func CountRecentBlocks(ctx context.Context, gdb *gorm.DB) (n int64, err error) {
	if !gdb.Migrator().HasTable(&models.RecentBlocks{}) {
		return 0, nil
	}
	err = gdb.WithContext(ctx).Raw("SELECT COUNT(*) FROM recent_blocks").Scan(&n).Error
	return n, err
}

// RunUnpackRecentBlocks moves them with the server stopped, and returns how many are left
// that an older version would miss.
// It can be stopped at any time and run again.
func RunUnpackRecentBlocks(ctx context.Context, gdb *gorm.DB, logger *slog.Logger) (left int64, err error) {
	if n, err := CountRecentBlocks(ctx, gdb); err != nil || n == 0 {
		return n, err
	}
	persister, err := NewDbPersister(gdb, 0)
	if err != nil {
		return 0, fmt.Errorf("init event persister: %w", err)
	}
	s := &Server{db: db.NewDB(gdb), logger: logger, evtpersister: persister, config: &config{BlockstoreVariant: BlockstoreVariantSqlite}}
	s.repoman = NewRepoMan(s)
	return s.unpackAll(ctx, true)
}
