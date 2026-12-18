package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"maps"
	mrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/recentblocks"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// allBlocks is every block of did's repo and its rev, wherever it is: tests that look
// at stored blocks go through it. A block in both places has the newer one of its revs. It
// is an error unless the row has it as a tree node, or the repo links it more than once.
func allBlocks(gdb *gorm.DB, did string) ([]models.Block, error) {
	var blocks []models.Block
	var row models.RecentBlocks
	if err := gdb.Transaction(func(tx *gorm.DB) error {
		if err := tx.Find(&blocks, "did = ?", did).Error; err != nil {
			return err
		}
		return tx.Find(&row, "did = ? AND "+recentblocks.Current, did).Error
	}); err != nil {
		return nil, err
	}
	var recent recentblocks.Row
	if row.Data != nil {
		var err error
		if recent, err = recentblocks.Decode(row.Root, row.Data); err != nil {
			return nil, err
		}
	}
	at := map[string]int{}
	for i, b := range blocks {
		at[string(b.Cid)] = i
	}
	kinds := map[string]bool{}
	for _, e := range recent.Entries {
		raw := string(e.CID.Bytes())
		if kinds[string(e.Kind)+raw] {
			return nil, fmt.Errorf("the row has the block %s twice", e.CID)
		}
		kinds[string(e.Kind)+raw] = true
		i, ok := at[raw]
		if !ok {
			at[raw] = len(blocks)
			blocks = append(blocks, models.Block{Did: did, Cid: e.CID.Bytes(), Rev: e.Rev, Value: e.Data})
			continue
		}
		if e.Kind != recentblocks.Node && !kinds[string(recentblocks.Node)+raw] {
			var keys int
			if err := gdb.Raw("SELECT COUNT(*) FROM records WHERE did = ? AND cid = ?", did, e.CID.String()).Scan(&keys).Error; err != nil {
				return nil, err
			}
			if e.Kind == recentblocks.Commit || keys < 2 {
				return nil, fmt.Errorf("the block %s is in both places, but %d records have it: %c %s, in blocks %s, %.60q", e.CID, keys, e.Kind, e.Rev, blocks[i].Rev, e.Data)
			}
		}
		blocks[i].Rev = max(blocks[i].Rev, e.Rev)
	}
	slices.SortFunc(blocks, func(a, b models.Block) int {
		return cmp.Or(strings.Compare(b.Rev, a.Rev), bytes.Compare(a.Cid, b.Cid))
	})
	return blocks, nil
}

// packRecent moves the newest blocks of did's repo from blocks to a row, at most n, as the
// version leaves them that writes such rows. It returns how many. A tree node goes there
// alone, and isn't counted in repeated_records then: a record with the same bytes stays, or
// goes too if r says so. So does a record that several keys have: the row has it for one of
// them, and blocks for the others if r says so. With leave the other nodes stay in blocks too, as if an older
// version had left them behind before. Either of the two can have an older rev then. The
// row says that it has all since the oldest rev of which this is true, or a newer one, or
// nothing.
func packRecent(ctx context.Context, gdb *gorm.DB, did string, n int, leave bool, r *mrand.Rand) (packed int, err error) {
	err = gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var had int64
		if err := tx.Raw("SELECT (SELECT COUNT(*) FROM recent_blocks WHERE did = ?) + (SELECT COUNT(*) FROM unfinished_imports WHERE did = ?)", did, did).Scan(&had).Error; err != nil || had > 0 {
			return err
		}
		var repo models.Repo
		if err := tx.Raw("SELECT did, root, rev FROM repos WHERE did = ?", did).Scan(&repo).Error; err != nil || len(repo.Root) == 0 {
			return err
		}
		root, err := repoRootCID(repo.Root)
		if err != nil {
			return err
		}
		bs := sqlite_blockstore.NewReadOnly(ctx, did, db.NewDB(tx))
		commit, err := readRepoCommit(bs, root)
		if err != nil {
			return err
		}
		nodes, records := map[cbor.CID]bool{}, map[cbor.CID]bool{}
		if err := repocore.WalkNodes(bs, commit.Data, func(c cbor.CID) { nodes[c] = true }, func(_ string, c cbor.CID) { records[c] = true }); err != nil {
			return err
		}
		var blocks []models.Block
		if err := tx.Raw("SELECT cid, rev, value FROM blocks WHERE did = ? AND length(rev) = 13 ORDER BY rev DESC", did).Scan(&blocks).Error; err != nil {
			return err
		}
		var entries []recentblocks.Entry
		for _, b := range blocks {
			c, err := cbor.ParseCIDBytes(b.Cid)
			if err != nil {
				return err
			}
			e := recentblocks.Entry{Rev: b.Rev, CID: c, Data: b.Value}
			gone := true
			switch {
			case c == root:
				if e.Kind = recentblocks.Commit; b.Rev != repo.Rev {
					return nil // a new account's first commit
				}
				entries = append(entries, e)
			case len(entries) >= n:
				continue
			case nodes[c]:
				e.Kind = recentblocks.Node
				entries = append(entries, e)
				if records[c] {
					if gone = r.IntN(2) == 0; gone {
						e.Kind = recentblocks.Record
						entries = append(entries, e)
					}
					if err := countOneLess(tx, did, b.Cid); err != nil {
						return err
					}
				} else if leave {
					gone = false
					old := []any{nil, "2222222222222", b.Rev, b.Rev}[r.IntN(4)]
					if old == b.Rev && r.IntN(2) == 0 {
						entries[len(entries)-1].Rev = "2222222222223"
					}
					if err := tx.Exec("UPDATE blocks SET rev = ? WHERE did = ? AND cid = ?", old, did, b.Cid).Error; err != nil {
						return err
					}
				}
			case records[c]:
				e.Kind = recentblocks.Record
				entries = append(entries, e)
				var links int
				if err := tx.Raw("SELECT links FROM repeated_records WHERE did = ? AND cid = ?", did, b.Cid).Scan(&links).Error; err != nil {
					return err
				}
				if links > 1 && r.IntN(2) == 0 {
					gone = false
					if err := leaveInBlocks(tx, did, b.Cid, []any{nil, "2222222222222", b.Rev}[r.IntN(3)]); err != nil {
						return err
					}
				}
			default:
				continue // an older version's leftover
			}
			if gone {
				if err := tx.Exec("DELETE FROM blocks WHERE did = ? AND cid = ?", did, b.Cid).Error; err != nil {
					return err
				}
			}
		}
		last := func(e recentblocks.Entry) string {
			if e.Kind == recentblocks.Commit {
				return e.Rev + "~"
			}
			return e.Rev
		}
		slices.SortStableFunc(entries, func(a, b recentblocks.Entry) int { return strings.Compare(last(a), last(b)) })
		after, err := newestElsewhere(tx, did)
		if err != nil {
			return err
		}
		switch r.IntN(4) {
		case 0:
			after = ""
		case 1:
			after = max(after, entries[r.IntN(len(entries))].Rev)
		}
		data, err := recentblocks.Encode(recentblocks.Row{After: after, Entries: entries}, r.IntN(2)*12000)
		if err != nil {
			return err
		}
		packed = len(entries)
		return tx.Create(&models.RecentBlocks{Did: did, Root: repo.Root, Data: data}).Error
	})
	return packed, err
}

// leaveInBlocks is for a block that is to be in the row and in blocks, there with rev.
func leaveInBlocks(tx *gorm.DB, did string, cid []byte, rev any) error {
	return errors.Join(tx.Exec("UPDATE blocks SET rev = ? WHERE did = ? AND cid = ?", rev, did, cid).Error, countOneLess(tx, did, cid))
}

// countOneLess takes the row's link to a block out of its count.
func countOneLess(tx *gorm.DB, did string, cid []byte) error {
	return errors.Join(tx.Exec("UPDATE repeated_records SET links = links - 1 WHERE did = ? AND cid = ?", did, cid).Error,
		tx.Exec("DELETE FROM repeated_records WHERE did = ? AND cid = ? AND links < 2", did, cid).Error)
}

// newestElsewhere returns the newest rev in blocks.
func newestElsewhere(gdb *gorm.DB, did string) (rev string, err error) {
	err = gdb.Raw("SELECT COALESCE(MAX(rev), '') FROM blocks WHERE did = ?", did).Scan(&rev).Error
	return rev, err
}

// checkBlockCount checks how many blocks checkAccountStatus counts.
func checkBlockCount(t *testing.T, s *Server, did string) {
	t.Helper()
	blocks, err := allBlocks(s.db.Client(), did)
	if err != nil {
		t.Fatal(err)
	}
	acct := &testAccount{Did: did, SigningKey: mustRepoActor(t, s, did).SigningKey}
	attachStatusDID(t, s, acct, did, "valid")
	if status := checkAccountStatus(t, s, acct); status.RepoBlocks != int64(len(blocks)) {
		t.Errorf("checkAccountStatus counts %d blocks of %d", status.RepoBlocks, len(blocks))
	}
}

// statusRefused tells whether checkAccountStatus gives an error instead of a wrong count.
func statusRefused(t *testing.T, s *Server, did string) bool {
	t.Helper()
	repo, err := s.getRepoActorByDid(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	attachStatusDID(t, s, &testAccount{Did: did, SigningKey: repo.SigningKey}, did, "valid")
	c, w := newRequestContext("GET", "/xrpc/com.atproto.server.checkAccountStatus", "", nil)
	c.Set("repo", repo)
	return s.handleServerCheckAccountStatus(c) != nil || w.Code != 200
}

// changeRow lets change have did's row and stores what comes out.
func changeRow(t *testing.T, s *Server, did string, change func(*recentblocks.Row)) {
	t.Helper()
	row, err := s.recentBlocks(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	change(&row)
	data, err := recentblocks.Encode(row, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Exec("UPDATE recent_blocks SET data = ? WHERE did = ?", data, did).Error; err != nil {
		t.Fatal(err)
	}
}

// moveOut moves single blocks from did's row to blocks, as the later version does if a
// block is too large for the row or if others need its room.
func moveOut(t *testing.T, s *Server, did string, raise bool, which func(recentblocks.Entry) bool) (moved int) {
	t.Helper()
	changeRow(t, s, did, func(row *recentblocks.Row) {
		row.Entries = slices.DeleteFunc(row.Entries, func(e recentblocks.Entry) bool {
			if e.Kind == recentblocks.Commit || !which(e) {
				return false
			}
			if err := s.db.Client().Exec("INSERT INTO blocks (did, cid, rev, value) VALUES (?, ?, ?, ?) ON CONFLICT (did, cid) DO UPDATE SET rev = max(COALESCE(rev, ''), excluded.rev)",
				did, e.CID.Bytes(), e.Rev, e.Data).Error; err != nil {
				t.Fatal(err)
			}
			if moved++; raise && row.After != "" {
				row.After = max(row.After, e.Rev)
			}
			return true
		})
	})
	return moved
}

func (w *world) packed(did string) (is bool) {
	w.must(w.mdb.gdb.Raw("SELECT COUNT(*) > 0 FROM recent_blocks WHERE did = ?", did).Scan(&is).Error, "look for a row of recent blocks")
	return is
}

// addRowLinks adds the links to counts that the account's row has to records which are in
// blocks too: see models.RecentBlocks.
func (w *world) addRowLinks(did string, counts map[string]int64) {
	var data []models.RecentBlocks
	w.must(w.mdb.gdb.Find(&data, "did = ? AND "+recentblocks.Current, did).Error, "load the recent blocks")
	for _, d := range data {
		row, err := recentblocks.Decode(d.Root, d.Data)
		w.must(err, "decode the recent blocks")
		for _, e := range row.Entries {
			var n int64
			w.must(w.mdb.gdb.Raw("SELECT COUNT(*) FROM blocks WHERE did = ? AND cid = ?", did, e.CID.Bytes()).Scan(&n).Error, "look for a recent block")
			if n > 0 && e.Kind == recentblocks.Record {
				counts[e.CID.String()] = max(counts[e.CID.String()], 1) + 1
			}
		}
	}
}

// pack leaves the account as a later version does.
func (w *world) pack(a *mAccount, op mOp, counts map[string]int) {
	if w.mdb.gdb.Dialector.Name() != "sqlite" || a.broken || len(a.recs) == 0 {
		return
	}
	n, err := packRecent(context.Background(), w.mdb.gdb, a.did, 1+op.A%20, false, mrand.New(mrand.NewPCG(op.Seed, 1)))
	w.must(err, "pack the recent blocks")
	if n > 0 {
		counts["pack"]++
	}
}

// unpack does what the server does in the background after a start.
func (w *world) unpack() {
	left, err := w.s.unpackAll(context.Background(), len(w.accts)%2 == 0)
	w.must(err, "move the recent blocks")
	if left != 0 {
		w.failf("%d rows of recent blocks are left", left)
	}
}

func mustPack(t *testing.T, s *Server, did string, n int, leave bool, seed uint64) []recentblocks.Entry {
	t.Helper()
	packed, err := packRecent(t.Context(), s.db.Client(), did, n, leave, mrand.New(mrand.NewPCG(seed, 2)))
	if err != nil {
		t.Fatal(err)
	}
	if packed == 0 {
		t.Fatal("nothing was packed")
	}
	entries, err := s.recentBlocks(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	return entries.Entries
}

func mustUnpackAll(t *testing.T, s *Server) {
	t.Helper()
	if left, err := s.unpackAll(t.Context(), false); err != nil || left != 0 {
		t.Fatalf("%d rows are left: %v", left, err)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM recent_blocks"); n != 0 {
		t.Fatalf("%d rows are left", n)
	}
}

func recentPost(typ OpType, key, text string) Op {
	op := Op{Type: typ, Collection: "app.bsky.feed.post", Rkey: &key}
	if typ != OpTypeDelete {
		op.Record = rmPostRecord(text)
	}
	return op
}

// busyRepo is an account with creates, updates, deletes and equal records.
func busyRepo(t *testing.T, writes int) (*Server, string) {
	s, did := newApplyWritesServer(t)
	s.echo = echo.New()
	s.echo.Validator = newTestValidator()
	s.addRoutes()
	for i := range writes {
		mustApply(t, s, did, recentPost(OpTypeCreate, fmt.Sprintf("k%03d", i*7%writes), fmt.Sprint(i%11)))
		if i%5 == 4 {
			mustApply(t, s, did, recentPost(OpTypeUpdate, fmt.Sprintf("k%03d", (i-3)*7%writes), fmt.Sprint("again", i)))
		}
		if i%9 == 8 {
			mustApply(t, s, did, recentPost(OpTypeDelete, fmt.Sprintf("k%03d", (i-5)*7%writes), ""))
		}
	}
	return s, did
}

func exported(t *testing.T, s *Server, did, since string) []string {
	t.Helper()
	var b bytes.Buffer
	if err := s.writeRepoCAR(t.Context(), &b, did, since); err != nil {
		t.Fatalf("getRepo since %q: %v", since, err)
	}
	_, cids := carBlocks(t, b.Bytes())
	return cids
}

// checkExport checks that getRepo sends what the repo has got since, each block once, the
// commit first and the others by their revs, the newest first.
func checkExport(t *testing.T, s *Server, did, since string) {
	t.Helper()
	blocks, err := allBlocks(s.db.Client(), did)
	if err != nil {
		t.Fatal(err)
	}
	revs := map[string]string{}
	for _, b := range blocks {
		if since == "" || b.Rev > since {
			c, err := cbor.ParseCIDBytes(b.Cid)
			if err != nil {
				t.Fatal(err)
			}
			revs[c.String()] = b.Rev
		}
	}
	got := exported(t, s, did, since)
	last := "~"
	for i, c := range got {
		rev, ok := revs[c]
		if !ok {
			// The commit is sent whatever since is.
			if i == 0 && since != "" {
				continue
			}
			t.Fatalf("getRepo since %q sends %s, which it has sent before or shouldn't", since, c)
		}
		delete(revs, c)
		if rev > last {
			t.Fatalf("getRepo since %q sends block %d, of %s, after one of %s", since, i, rev, last)
		}
		last = rev
	}
	if len(revs) > 0 {
		t.Fatalf("getRepo since %q sends %d blocks and not %v", since, len(got), revs)
	}
	if root := toAtmos(t, currentRoot(t, s, did)).String(); got[0] != root {
		t.Fatalf("getRepo since %q begins with %s, not with the commit %s", since, got[0], root)
	}
}

// Every read of a repo has the same answer wherever its last blocks are.
func TestReadsOfRecentBlocks(t *testing.T) {
	s, did := busyRepo(t, 60)
	ctx := t.Context()
	blocks, err := allBlocks(s.db.Client(), did)
	if err != nil {
		t.Fatal(err)
	}
	revs := []string{""}
	var keys []cidutil.Key
	for _, b := range blocks {
		k, err := cidutil.CastKey(b.Cid)
		if err != nil {
			t.Fatal(err)
		}
		if keys = append(keys, k); !slices.Contains(revs, b.Rev) {
			revs = append(revs, b.Rev)
		}
	}
	absent, err := cidutil.CastKey(cbor.ComputeCID(cbor.CodecDagCBOR, []byte("absent")).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	reads := func() map[string]string {
		out := map[string]string{}
		for _, rev := range revs {
			cids := exported(t, s, did, rev)
			slices.Sort(cids)
			out["getRepo "+rev] = fmt.Sprint(cids)
			if rev != "" {
				local, err := s.recordsSince(ctx, did, rev)
				if err != nil {
					t.Fatal(err)
				}
				out["recordsSince "+rev] = fmt.Sprintf("%+v", local)
			}
		}
		for some := range slices.Chunk(append(slices.Clone(keys), absent), 7) {
			got, err := s.readBlocks(ctx, did, some)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range slices.Sorted(maps.Keys(got)) {
				out["getBlocks"] += fmt.Sprintf("%x=%x ", k, got[k])
			}
		}
		for i := range 60 {
			res := serve(s, "GET", fmt.Sprintf("/xrpc/com.atproto.sync.getRecord?did=%s&collection=app.bsky.feed.post&rkey=k%03d", did, i), "", nil)
			out[fmt.Sprint("getRecord ", i)] = fmt.Sprint(res.Code, " ", res.Body.String())
		}
		for _, path := range []string{"getLatestCommit", "getRepoStatus"} {
			out[path] = serve(s, "GET", "/xrpc/com.atproto.sync."+path+"?did="+did, "", nil).Body.String()
		}
		gc, err := RunRepoGcMigration(ctx, s.db.Client(), RepoGcOptions{Dids: []string{did}, DryRun: true, Logger: discardLogger()})
		if err != nil || gc[0].Err != nil {
			t.Fatal(err, gc)
		}
		out["gc-repos"] = fmt.Sprintf("%+v", gc)
		if err := s.db.Transaction(ctx, func(tx *db.DB) error {
			rev, err := headCommitRev(ctx, tx, did)
			out["headCommitRev"] = rev
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	want := reads()
	for _, n := range []int{1, 2, 5, 17, 40, 1000} {
		for _, leave := range []bool{false, true} {
			t.Run(fmt.Sprint(n, leave), func(t *testing.T) {
				entries := mustPack(t, s, did, n, leave, uint64(n))
				got := reads()
				for k, v := range want {
					if got[k] != v {
						t.Errorf("%s with %d blocks in the row: %.300s\nwant %.300s", k, len(entries), got[k], v)
					}
				}
				for _, rev := range revs {
					checkExport(t, s, did, rev)
				}
				mustUnpackAll(t, s)
				after, err := allBlocks(s.db.Client(), did)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(after, blocks) {
					t.Error("other blocks than before, or with other revs")
				}
				s.noRecentBlocks.Store(true) // as unpackRoutine does
				for k, v := range reads() {
					if want[k] != v {
						t.Errorf("%s without any row: %.300s\nwant %.300s", k, v, want[k])
					}
				}
				checkExport(t, s, did, "")
				s.noRecentBlocks.Store(false)
				if leave {
					// They count twice now, so none that the repo needs can go. A check
					// of the whole repo sets that right.
					if err := errors.Join(s.db.Client().Exec("UPDATE repos SET checked_rev = '' WHERE did = ?", did).Error, s.checkRepos(ctx)); err != nil {
						t.Fatal(err)
					}
				}
				checkLinks(t, s, did)
			})
		}
	}
}

// exportsSince returns what getRepo sends since each of the revs, and the blocks in the
// order of their CIDs. It checks that the commit is first and that no block comes before a
// newer one, or twice.
func exportsSince(t *testing.T, s *Server, did string, sinces []string, revs map[string]string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	head := toAtmos(t, currentRoot(t, s, did)).String()
	for _, since := range sinces {
		var b bytes.Buffer
		if err := s.writeRepoCAR(t.Context(), &b, did, since); err != nil {
			t.Fatalf("getRepo since %q: %v", since, err)
		}
		car, err := carutil.NewReader(&b)
		if err != nil {
			t.Fatal(err)
		}
		var blocks []string
		last := "~"
		for {
			block, err := car.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			rev, ok := revs[block.CID.String()]
			if len(blocks) == 0 && (block.CID.String() != head || car.Roots[0].String() != head) {
				t.Fatalf("getRepo since %q begins with %s, and the head is %s", since, block.CID, head)
			} else if !ok || rev > last {
				t.Fatalf("getRepo since %q sends block %d, of %q, after one of %s", since, len(blocks), rev, last)
			}
			last = rev
			blocks = append(blocks, fmt.Sprintf("%s %x", block.CID, block.Data))
		}
		slices.Sort(blocks)
		if len(slices.Compact(slices.Clone(blocks))) != len(blocks) {
			t.Fatalf("getRepo since %q sends a block twice", since)
		}
		out[since] = blocks
	}
	return out
}

// sincesOf returns every rev of the repo's blocks, some that never were, before, after and
// in between, and "". The other result is the rev of each block.
func sincesOf(t *testing.T, s *Server, did string) (sinces []string, revs map[string]string) {
	t.Helper()
	blocks, err := allBlocks(s.db.Client(), did)
	if err != nil {
		t.Fatal(err)
	}
	seen, revs := map[string]bool{"": true, "2222222222222": true, "zzzzzzzzzzzzz": true}, map[string]string{}
	for _, b := range blocks {
		c, err := cbor.ParseCIDBytes(b.Cid)
		if err != nil {
			t.Fatal(err)
		}
		revs[c.String()] = b.Rev
		if seen[b.Rev] = true; len(b.Rev) == 13 {
			seen[b.Rev[:12]+"2"], seen[b.Rev[:12]+"z"], seen[b.Rev[:12]] = true, true, true
		}
	}
	return slices.Sorted(maps.Keys(seen)), revs
}

// Whatever happened to a repo before: with a row of its last blocks, getRepo sends the same
// blocks since each rev as if all were in blocks, and nothing finds fault with what the row
// says about itself.
func TestExportsSinceWithRow(t *testing.T) {
	seen := map[string]int{}
	for seed := range uint64(60) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			defer fatalFailure(t)
			mdb, done := newSeqRunner(t, "sqlite").open()
			defer done()
			w, a := importWorld(t, mdb)
			defer func() { w.stopEvts() }()
			s, did, r := w.s, a.did, mrand.New(mrand.NewPCG(seed, 7))
			log := &lockedBuffer{}
			s.logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelError}))
			w.setActive(a, false) // as imports need it
			keys, next := []string{}, 0
			for round := range 6 {
				if r.IntN(4) == 0 {
					car, _ := w.importCAR(a, mOp{A: r.IntN(12), B: r.IntN(5) - 2, Seed: seed*100 + uint64(round)})
					if got := w.session(t.Context(), a, importRequest(car)); got.code != 200 {
						t.Fatalf("import: %s", got)
					}
					keys = nil
					seen["import"]++
				}
				for range r.IntN(9) {
					text := fmt.Sprint(r.IntN(5))
					if r.IntN(3) == 0 {
						text = strings.Repeat("long ", 600)
					}
					switch k := r.IntN(max(1, len(keys))); {
					case len(keys) < 3 || r.IntN(3) == 0:
						next++
						keys = append(keys, fmt.Sprint("mine", next))
						mustApply(t, s, did, recentPost(OpTypeCreate, keys[len(keys)-1], text))
						seen["create"]++
					case r.IntN(2) == 0:
						mustApply(t, s, did, recentPost(OpTypeUpdate, keys[k], text+" again"))
						seen["update"]++
					default:
						mustApply(t, s, did, recentPost(OpTypeDelete, keys[k], ""))
						keys = slices.Delete(keys, k, k+1)
						seen["delete"]++
					}
				}

				sinces, revs := sincesOf(t, s, did)
				want := exportsSince(t, s, did, sinces, revs)
				if n, err := packRecent(t.Context(), s.db.Client(), did, r.IntN(50), r.IntN(3) == 0, r); err != nil {
					t.Fatal(err)
				} else if n == 0 {
					continue
				}
				switch r.IntN(4) {
				case 0:
					seen["too large"] += moveOut(t, s, did, true, func(e recentblocks.Entry) bool { return len(e.Data) > 1000 })
				case 1:
					n := r.IntN(12)
					seen["moved early"] += moveOut(t, s, did, true, func(recentblocks.Entry) bool { n--; return n >= 0 })
				case 2:
					seen["any moved"] += moveOut(t, s, did, true, func(recentblocks.Entry) bool { return r.IntN(3) == 0 })
				}
				row, err := s.recentBlocks(t.Context(), did)
				if err != nil {
					t.Fatal(err)
				}
				got := exportsSince(t, s, did, sinces, revs)
				for _, since := range sinces {
					if !slices.Equal(got[since], want[since]) {
						t.Errorf("getRepo since %q sends %d blocks, not the %d as without the row, which is from %q on", since, len(got[since]), len(want[since]), row.After)
					}
					switch {
					case row.HasSince(since) && len(want[since]) > 1:
						seen["the row alone"]++
					case row.HasSince(since):
						seen["the commit alone"]++
					case row.After == "":
						seen["the row doesn't say"]++
					default:
						seen["older than the row"]++
					}
				}
				if err := s.checkAfter(t.Context(), s.db, did, row); err != nil {
					t.Fatal(err)
				}
				if r.IntN(2) == 0 { // or the next write does it
					mustUnpackAll(t, s)
				}
			}
			mustUnpackAll(t, s)
			if said := log.String(); said != "" {
				t.Error(said)
			}
		})
	}
	for _, want := range []string{"import", "create", "update", "delete", "too large", "moved early", "any moved", "the row alone", "the commit alone", "the row doesn't say", "older than the row"} {
		if seen[want] < 10 {
			t.Errorf("%q only %d times", want, seen[want])
		}
	}
	t.Log(seen)
}

// If a row says that it has all since a rev, and it hasn't, then getRepo leaves blocks out.
// The exports differ from those without the row, and whatever checks a row says so. Each
// case is a mistake that the later version could make when it writes rows. With the right
// rev nothing complains.
func TestRowThatLacksBlocks(t *testing.T) {
	// Each leaves a row, and changes nothing about the repo.
	for name, pack := range map[string]func(t *testing.T, w *world, did string, right bool){
		"a block is too large for the row": func(t *testing.T, w *world, did string, right bool) {
			if moveOut(t, w.s, did, right, func(e recentblocks.Entry) bool { return len(e.Data) > 1000 }) == 0 {
				t.Fatal("none is large")
			}
		},
		"blocks were moved out early": func(t *testing.T, w *world, did string, right bool) {
			n := 6
			moveOut(t, w.s, did, right, func(recentblocks.Entry) bool { n--; return n >= 0 })
		},
		"an import came before": func(t *testing.T, w *world, did string, right bool) {
			first := "" // of the import, or later
			moveOut(t, w.s, did, right, func(e recentblocks.Entry) bool {
				if first == "" {
					first = e.Rev
				}
				return e.Rev == first
			})
		},
		"a record is a node of the row": func(t *testing.T, w *world, did string, right bool) {
			// An older version left the block behind, or a record has the same bytes.
			changeRow(t, w.s, did, func(row *recentblocks.Row) {
				e := &row.Entries[len(row.Entries)-2]
				if err := w.s.db.Client().Exec("INSERT INTO blocks (did, cid, rev, value) VALUES (?, ?, ?, ?)", did, e.CID.Bytes(), e.Rev, e.Data).Error; err != nil {
					t.Fatal(err)
				}
				if right {
					row.After = max(row.After, e.Rev)
				}
				moved := *e
				moved.Kind, moved.Rev = recentblocks.Node, row.Entries[0].Rev
				row.Entries = slices.Insert(slices.Delete(row.Entries, len(row.Entries)-2, len(row.Entries)-1), 1, moved)
			})
		},
	} {
		for _, right := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, the right rev %v", name, right), func(t *testing.T) {
				defer fatalFailure(t)
				mdb, done := newSeqRunner(t, "sqlite").open()
				defer done()
				w, a := importWorld(t, mdb)
				defer func() { w.stopEvts() }()
				s, did := w.s, a.did
				log := &lockedBuffer{}
				s.logger = slog.New(slog.NewTextHandler(log, nil))
				old := repoRev(t, s, did)
				w.importRepo(a, mOp{A: 1, Seed: 3}, map[string]int{})
				for i := range 6 {
					mustApply(t, s, did, recentPost(OpTypeCreate, fmt.Sprint("mine", i), strings.Repeat("long", i%2*300)))
				}
				sinces, revs := sincesOf(t, s, did)
				want := exportsSince(t, s, did, sinces, revs)
				mustPack(t, s, did, 1000, false, 1)
				// All blocks are in the row now, those of the import too. What blocks has as
				// well was there before.
				if err := s.db.Client().Exec("UPDATE blocks SET rev = '2222222222222' WHERE did = ?", did).Error; err != nil {
					t.Fatal(err)
				}
				changeRow(t, s, did, func(row *recentblocks.Row) { row.After = old })
				if said := complaints(t, s, did, log); said != 0 {
					t.Fatalf("%d complaints about a row that has everything", said)
				}
				pack(t, w, did, right)

				lost := 0
				got := map[string][]string{}
				for _, since := range sinces {
					got[since] = exported(t, s, did, since)
					if len(got[since]) != len(want[since]) {
						lost++
					}
				}
				said := complaints(t, s, did, log)
				before := strings.Count(log.String(), "can lack blocks")
				mustUnpackAll(t, s)
				unpacked := strings.Count(log.String(), "can lack blocks") > before
				if right && (lost != 0 || said != 0 || unpacked) {
					t.Errorf("%d exports lack blocks, %d complaints, unpacking complains: %v", lost, said, unpacked)
				}
				if !right && (lost == 0 || said != 2 || !unpacked) {
					t.Errorf("%d exports lack blocks, %d of 2 complaints, unpacking complains: %v", lost, said, unpacked)
				}
				for since, blocks := range exportsSince(t, s, did, sinces, revs) {
					if !slices.Equal(blocks, want[since]) {
						t.Errorf("since %q there are other blocks afterwards", since)
					}
				}
			})
		}
	}
}

// complaints returns how many of checkAfter and gc-repos say that the row lacks blocks.
func complaints(t *testing.T, s *Server, did string, log *lockedBuffer) int {
	t.Helper()
	before := strings.Count(log.String(), "can lack blocks")
	row, err := s.recentBlocks(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.checkAfter(t.Context(), s.db, did, row); err != nil {
		t.Fatal(err)
	}
	res, err := RunRepoGcMigration(t.Context(), s.db.Client(), RepoGcOptions{Dids: []string{did}, DryRun: true, Logger: s.logger})
	if err != nil || res[0].Err != nil {
		t.Fatal(err, res)
	}
	return strings.Count(log.String(), "can lack blocks") - before
}

// laterRows are the two ways in which a later version can write a row that this one can't
// read. Each changes one of this version.
var laterRows = map[string]func(data []byte) []byte{
	"another first byte": func(data []byte) []byte {
		data[0] = recentblocks.Version + 1
		copy(data[1:], "\x01\x02\x03\x04") // its own sum, as that covers the version
		return data
	},
	// If this one took such a block for a record or a node, it would be sent as one, and
	// stored in blocks.
	"another kind of block": func(data []byte) []byte {
		data[recentblocks.OldestRev-2] = 'x' // the first one's
		sum := crc32.Checksum(append([]byte{recentblocks.Version}, data[5:]...), crc32.MakeTable(crc32.Castagnoli))
		binary.BigEndian.PutUint32(data[1:], sum)
		return data
	},
}

// makeLater has did's row written by a later version.
func makeLater(t *testing.T, s *Server, did, how string) {
	t.Helper()
	changeRow(t, s, did, func(*recentblocks.Row) {}) // without zeros after the last block
	var row models.RecentBlocks
	if err := s.db.Client().First(&row, "did = ?", did).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Exec("UPDATE recent_blocks SET data = ? WHERE did = ?", laterRows[how](row.Data), did).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := s.recentBlocks(t.Context(), did); !errors.Is(err, recentblocks.ErrVersion) || errors.Is(err, recentblocks.ErrDamaged) {
		t.Fatalf("%s: %v", how, err)
	}
}

// A row that a later version wrote in another format is an error for whoever needs it, and
// stays as it is. Nobody takes it for empty, or for damaged.
func TestRowOfALaterVersion(t *testing.T) {
	for how := range laterRows {
		t.Run(how, func(t *testing.T) { testRowOfALaterVersion(t, how) })
	}
}

func testRowOfALaterVersion(t *testing.T, how string) {
	defer fatalFailure(t)
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w, a := importWorld(t, mdb)
	defer func() { w.stopEvts() }()
	s, did, ctx := w.s, a.did, t.Context()
	log := &lockedBuffer{}
	s.logger = slog.New(slog.NewTextHandler(log, nil))
	w.setActive(a, false) // as an import needs it
	entries := mustPack(t, s, did, 8, false, 1)
	makeLater(t, s, did, how)
	state := func() string {
		var out string
		w.must(s.db.Raw(ctx, "SELECT (SELECT hex(root) || rev FROM repos WHERE did = ?1) || (SELECT hex(data) FROM recent_blocks WHERE did = ?1) || (SELECT COUNT(*) FROM blocks WHERE did = ?1)", nil, did).Scan(&out).Error, "read the state")
		return out
	}
	before, rev := state(), repoRev(t, s, did)

	car, _ := w.importCAR(a, mOp{A: 1, Seed: 11})
	for name, do := range map[string]func() error{
		"getRepo":            func() error { return s.writeRepoCAR(ctx, io.Discard, did, "") },
		"getRepo with since": func() error { return s.writeRepoCAR(ctx, io.Discard, did, rev) },
		"getBlocks": func() error {
			key, err := cidutil.CastKey(entries[0].CID.Bytes())
			w.must(err, "make a key")
			_, err = s.readBlocks(ctx, did, []cidutil.Key{key})
			return err
		},
		"a proof": func() error {
			_, err := sqlite_blockstore.NewReadOnly(ctx, did, s.db).GetBlock(entries[0].CID)
			return err
		},
		"recordsSince": func() error { _, err := s.recordsSince(ctx, did, rev); return err },
		"moving it":    func() error { return s.unpackRecentBlocks(ctx, s.db, did) },
		"another write": func() error {
			repo, err := s.getRepoActorByDid(ctx, did)
			w.must(err, "get the account")
			_, err = s.repoman.applyWrites(ctx, repo.Repo, []Op{recentPost(OpTypeCreate, "mine", "x")}, nil, nil)
			return err
		},
		"gc-repos": func() error {
			res, err := RunRepoGcMigration(ctx, s.db.Client(), RepoGcOptions{Dids: []string{did}, Logger: discardLogger()})
			w.must(err, "gc-repos")
			return res[0].Err
		},
		"a dry run of gc-repos": func() error {
			res, err := RunRepoGcMigration(ctx, s.db.Client(), RepoGcOptions{Dids: []string{did}, DryRun: true, Logger: discardLogger()})
			w.must(err, "gc-repos")
			return res[0].Err
		},
		"an import": func() error {
			if got := w.session(ctx, a, importRequest(car)); got.code != 500 {
				return fmt.Errorf("import: %s", got)
			}
			return recentblocks.ErrVersion // the answer doesn't say so
		},
	} {
		if err := do(); !errors.Is(err, recentblocks.ErrVersion) {
			t.Errorf("%s: %v", name, err)
		}
		if state() != before {
			t.Fatalf("%s changed the repo", name)
		}
	}
	uncheck(t, s, did)
	if err := s.checkRepos(ctx); err != nil {
		t.Errorf("the background check: %v", err)
	}
	if state() != before {
		t.Error("the background check changed the repo")
	}
	if !strings.Contains(log.String(), "a later version of cocoon") {
		t.Errorf("the log doesn't say what is wrong: %s", log.String())
	}
}

// What a later version keeps beside the row, to save reads, is in another column. Nobody
// here minds it, and it goes with the row.
func TestRowWithAColumnOfALaterVersion(t *testing.T) {
	s, did := busyRepo(t, 5)
	mustPack(t, s, did, 8, false, 1)
	d := s.db.Client()
	if err := errors.Join(d.Exec("ALTER TABLE recent_blocks ADD COLUMN copy blob").Error, d.Exec("UPDATE recent_blocks SET copy = x'01'").Error); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM recent_blocks WHERE copy = x'01'"); n != 1 {
		t.Fatal("the migration removes it")
	}
	sinces, _ := sincesOf(t, s, did)
	for _, since := range sinces {
		checkExport(t, s, did, since)
	}
	checkWhole(t, s, did)
	mustApply(t, s, did, recentPost(OpTypeCreate, "new", "x"))
	if n := countRows(t, s, "SELECT COUNT(*) FROM recent_blocks"); n != 0 {
		t.Fatal("the row is still there")
	}
	checkWhole(t, s, did)
	checkLinks(t, s, did)
}

// Who moves the rows of all accounts passes over those that only a later version can read,
// and says so once.
func TestUnpackAllButLaterRows(t *testing.T) {
	for name, run := range map[string]func(s *Server) (int64, error){
		"beside others": func(s *Server) (int64, error) { return s.unpackAll(t.Context(), false) },
		"the command":   func(s *Server) (int64, error) { return RunUnpackRecentBlocks(t.Context(), s.db.Client(), s.logger) },
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := busyRepo(t, 1)
			log := &lockedBuffer{}
			s.logger = slog.New(slog.NewTextHandler(log, nil))
			var dids, later []string
			for i := range 12 {
				acct := s.createTestAccount(t, fmt.Sprintf("user%d.pds.test", i))
				s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
				mustApply(t, s, acct.Did, recentPost(OpTypeCreate, "one", "x"))
				mustPack(t, s, acct.Did, 5, false, uint64(i))
				dids = append(dids, acct.Did)
			}
			slices.Sort(dids) // the order in which they are moved
			for i, how := range map[int]string{0: "another first byte", 6: "another kind of block"} {
				makeLater(t, s, dids[i], how)
				later = append(later, dids[i])
			}
			slices.Sort(later)
			rows := func() (rows []models.RecentBlocks) {
				t.Helper()
				if err := s.db.Client().Order("did").Find(&rows).Error; err != nil {
					t.Fatal(err)
				}
				return rows
			}
			before := slices.DeleteFunc(rows(), func(r models.RecentBlocks) bool { return !slices.Contains(later, r.Did) })
			for range 2 {
				said := log.String()
				if left, err := run(s); err != nil || left != 2 {
					t.Fatalf("%d are left: %v", left, err)
				}
				if got := rows(); !reflect.DeepEqual(got, before) {
					t.Fatalf("%d rows are left, or others than the two", len(got))
				}
				said = strings.TrimPrefix(log.String(), said)
				if n := strings.Count(said, "only a later version of cocoon can read"); n != 1 || !strings.Contains(said, "accounts=2 first="+later[0]) || strings.Contains(said, "moved the last blocks of all accounts") {
					t.Errorf("it says %d times what it has passed over: %s", n, said)
				}
			}
			for _, did := range dids {
				if !slices.Contains(later, did) {
					checkWhole(t, s, did)
					checkLinks(t, s, did)
				}
			}
		})
	}
}

// recordRows returns the account's records.
func recordRows(t *testing.T, s *Server, did string) map[string]string {
	t.Helper()
	var rows []models.Record
	if err := s.db.Client().Find(&rows, "did = ?", did).Error; err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rows {
		out[r.Nsid+"/"+r.Rkey] = r.Cid
	}
	return out
}

// checkWhole checks that the repo has a block for each link and the records of the table,
// and that another write works.
func checkWhole(t *testing.T, s *Server, did string) {
	t.Helper()
	root := toAtmos(t, currentRoot(t, s, did))
	blocks, err := allBlocks(s.db.Client(), did)
	if err != nil {
		t.Fatal(err)
	}
	have := map[cbor.CID]bool{}
	for _, b := range blocks {
		c, err := cbor.ParseCIDBytes(b.Cid)
		if err != nil {
			t.Fatal(err)
		}
		have[c] = c == cbor.ComputeCID(c.Codec(), b.Value)
	}
	if !have[root] {
		t.Fatal("the commit is missing")
	}
	bs := sqlite_blockstore.NewReadOnly(t.Context(), did, s.db)
	commit, err := readRepoCommit(bs, root)
	if err != nil {
		t.Fatal(err)
	}
	inTree := map[string]string{}
	if err := repocore.WalkNodes(bs, commit.Data, nil, func(key string, c cbor.CID) {
		if inTree[key] = c.String(); !have[c] {
			t.Errorf("the repo has lost the block of %s, %s", key, c)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if got := recordRows(t, s, did); !maps.Equal(got, inTree) {
		t.Errorf("the table has %d records, the tree %d, or others", len(got), len(inTree))
	}
	checkExport(t, s, did, "")
}

// A record in the row that this version writes again under a second key, and then deletes
// there, is still in the repo.
func TestRecentRecordWrittenAgain(t *testing.T) {
	for n := range 6 {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s, did := busyRepo(t, 1)
			mustApply(t, s, did, recentPost(OpTypeCreate, "one", "x"))
			mustPack(t, s, did, n, false, uint64(n))
			mustApply(t, s, did, recentPost(OpTypeCreate, "two", "x"))
			mustPack(t, s, did, n, false, uint64(n))
			mustApply(t, s, did, recentPost(OpTypeDelete, "two", ""))
			checkWhole(t, s, did)
			checkLinks(t, s, did)
			mustApply(t, s, did, recentPost(OpTypeDelete, "one", ""))
			checkLinks(t, s, did)
		})
	}
}

// The version that writes rows doesn't look whether blocks has a new record already. So one
// that two keys have is in both places, with a link in each.
func TestRecentRecordInBothPlaces(t *testing.T) {
	del := func(key string) Op { return recentPost(OpTypeDelete, key, "") }
	for name, tc := range map[string]struct {
		steps [][]Op
		left  int // how many keys have the record then
	}{
		"moved":             {left: 2},
		"older key goes":    {steps: [][]Op{{del("one")}}, left: 1},
		"newer key goes":    {steps: [][]Op{{del("two")}}, left: 1},
		"both go":           {steps: [][]Op{{del("one"), del("two")}}},
		"one after another": {steps: [][]Op{{del("two")}, {del("one")}}},
		"older key changes": {steps: [][]Op{{recentPost(OpTypeUpdate, "one", "y")}}, left: 1},
		"a third key":       {steps: [][]Op{{recentPost(OpTypeCreate, "three", "x")}}, left: 3},
		"another write":     {steps: [][]Op{{recentPost(OpTypeCreate, "three", "y")}}, left: 2},
	} {
		t.Run(name, func(t *testing.T) {
			s, did := busyRepo(t, 5)
			ctx := t.Context()
			mustApply(t, s, did, recentPost(OpTypeCreate, "one", "x"))
			mustApply(t, s, did, recentPost(OpTypeCreate, "between", "z"))
			mustApply(t, s, did, recentPost(OpTypeCreate, "two", "x"))
			c, err := cbor.ParseCIDString(recordRows(t, s, did)["app.bsky.feed.post/two"])
			if err != nil {
				t.Fatal(err)
			}
			sinces, _ := sincesOf(t, s, did)
			want := map[string][]string{}
			for _, since := range sinces {
				want[since] = exported(t, s, did, since)
			}

			var data []byte
			for _, e := range mustPack(t, s, did, 12, false, 1) {
				if e.CID == c {
					data = e.Data
				}
			}
			if data == nil {
				t.Fatal("the record isn't in the row")
			}
			if countRows(t, s, "SELECT COUNT(*) FROM blocks WHERE did = ? AND cid = ?", did, c.Bytes()) == 0 {
				if err := errors.Join(s.db.Client().Create(&models.Block{Did: did, Cid: c.Bytes(), Rev: "2222222222222", Value: data}).Error,
					countOneLess(s.db.Client(), did, c.Bytes())); err != nil {
					t.Fatal(err)
				}
			}
			if n := repeatedRows(t, s, did)[c]; n != 0 {
				t.Fatalf("it has a count of %d, with one link in each place", n)
			}

			for _, since := range sinces {
				checkExport(t, s, did, since)
				if got := exported(t, s, did, since); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want[since]))) {
					t.Errorf("getRepo since %q has %d blocks, and %d before", since, len(got), len(want[since]))
				}
			}
			key, err := cidutil.CastKey(c.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if got, err := s.readBlocks(ctx, did, []cidutil.Key{key}); err != nil || len(got) != 1 {
				t.Errorf("getBlocks: %d, %v", len(got), err)
			}
			if _, err := sqlite_blockstore.NewReadOnly(ctx, did, s.db).GetBlock(c); err != nil {
				t.Errorf("a proof: %v", err)
			}
			checkBlockCount(t, s, did)
			checkWhole(t, s, did)

			if tc.steps == nil {
				if err := s.unpackRecentBlocks(ctx, s.db, did); err != nil {
					t.Fatal(err)
				}
			}
			for _, step := range tc.steps {
				mustApply(t, s, did, step...)
				checkWhole(t, s, did)
				checkLinks(t, s, did)
			}
			checkWhole(t, s, did)
			checkLinks(t, s, did)
			if n := repeatedRows(t, s, did)[c]; n > 1 != (tc.left > 1) || tc.left > 1 && int(n) != tc.left {
				t.Errorf("a count of %d, want %d", n, tc.left)
			}
			if n := countRows(t, s, "SELECT COUNT(*) FROM blocks WHERE did = ? AND cid = ?", did, c.Bytes()); n > 0 != (tc.left > 0) {
				t.Errorf("%d keys have the record, and blocks has it %d times", tc.left, n)
			}
		})
	}
}

// An older version that was started although there was a row, and that has written: the row
// is of another head. No reader takes anything from it, and it goes without a trace.
func TestRowOfAnotherHead(t *testing.T) {
	setUp := func(t *testing.T) (s *Server, did, since, gone string, again cbor.CID) {
		s, did = busyRepo(t, 3)
		mustApply(t, s, did, recentPost(OpTypeCreate, "one", "x"))
		mustApply(t, s, did, recentPost(OpTypeCreate, "secret", "deleted since"))
		gone = recordRows(t, s, did)["app.bsky.feed.post/secret"]
		mustPack(t, s, did, 100, false, 1)
		// getRepo would need no more than this row for since, were it the head's.
		changeRow(t, s, did, func(row *recentblocks.Row) {
			var err error
			if row.After, err = newestElsewhere(s.db.Client(), did); err != nil {
				t.Fatal(err)
			}
			row.After = max(row.After, "2222222222222")
		})
		var row models.RecentBlocks
		if err := s.db.Client().Take(&row, "did = ?", did).Error; err != nil {
			t.Fatal(err)
		}
		mustUnpackAll(t, s) // so that the older version can write at all
		mustApply(t, s, did, recentPost(OpTypeDelete, "one", ""), recentPost(OpTypeDelete, "secret", ""))
		since = repoRev(t, s, did)
		mustApply(t, s, did, recentPost(OpTypeCreate, "again", "x")) // as "one" was
		c, err := cbor.ParseCIDString(recordRows(t, s, did)["app.bsky.feed.post/again"])
		if err != nil {
			t.Fatal(err)
		}
		if err := s.db.Client().Create(&row).Error; err != nil {
			t.Fatal(err)
		}
		return s, did, since, gone, c
	}
	reads := func(t *testing.T, s *Server, did, since, gone string, again cbor.CID) {
		t.Helper()
		c, err := cbor.ParseCIDString(gone)
		if err != nil {
			t.Fatal(err)
		}
		k, err := cidutil.CastKey(c.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		blocks, err := allBlocks(s.db.Client(), did)
		if err != nil {
			t.Fatal(err)
		}
		if recent, err := s.blocksSince(t.Context(), did, "2222222222222"); err != nil || len(recent) != len(blocks) {
			t.Errorf("read-after-write looks at %d blocks of %d, %v", len(recent), len(blocks), err)
		}
		if got, err := s.readBlocks(t.Context(), did, []cidutil.Key{k}); err != nil || len(got) > 0 {
			t.Errorf("getBlocks sends a record that isn't in the repo any more: %d, %v", len(got), err)
		}
		if _, err := sqlite_blockstore.NewReadOnly(t.Context(), did, s.db).GetBlock(c); !errors.Is(err, mst.ErrBlockNotFound) {
			t.Errorf("a record that isn't in the repo any more is found: %v", err)
		}
		if slices.Contains(exported(t, s, did, ""), gone) {
			t.Error("getRepo sends a record that isn't in the repo any more")
		}
		if !slices.Contains(exported(t, s, did, since), again.String()) {
			t.Error("getRepo doesn't send a record of after since")
		}
		if local, err := s.recordsSince(t.Context(), did, since); err != nil || len(local.posts) != 1 {
			t.Errorf("read-after-write finds %+v, %v", local, err)
		}
		checkBlockCount(t, s, did)
		if row, err := s.recentBlocks(t.Context(), did); err != nil || len(row.Entries) > 0 {
			t.Errorf("gc-repos looks at %d blocks of the other head, %v", len(row.Entries), err)
		}
		checkExport(t, s, did, "")
	}
	for name, act := range map[string]func(t *testing.T, s *Server, did string){
		"nothing":       func(t *testing.T, s *Server, did string) {},
		"in background": func(t *testing.T, s *Server, did string) { mustUnpackAll(t, s); checkLinks(t, s, did) },
		"write": func(t *testing.T, s *Server, did string) {
			mustApply(t, s, did, recentPost(OpTypeCreate, "third", "x"))
			mustApply(t, s, did, recentPost(OpTypeDelete, "third", ""))
			checkLinks(t, s, did)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, did, since, gone, again := setUp(t)
			act(t, s, did)
			reads(t, s, did, since, gone, again)
			checkWhole(t, s, did)
		})
	}
}

// A damaged row costs an account nothing that is stored elsewhere too.
func TestDamagedRow(t *testing.T) {
	flip := func(at int) func([]byte) []byte {
		return func(b []byte) []byte { b[(at+len(b))%len(b)] ^= 1; return b }
	}
	damages := map[string]func([]byte) []byte{
		"cut off":        func(b []byte) []byte { return b[:len(b)/2] },
		"empty":          func(b []byte) []byte { return []byte{} },
		"zeros":          func(b []byte) []byte { return make([]byte, len(b)) },
		"other version":  flip(0),
		"other number":   flip(6),
		"other sum":      flip(2),
		"other rev":      flip(recentblocks.OldestRev + 5),
		"other CID":      flip(recentblocks.OldestRev + recentblocks.RevSize + 20),
		"a block's byte": flip(recentblocks.OldestRev + recentblocks.RevSize + 60),
		"the last byte":  flip(-1),
		"wrong when it was written": func(b []byte) []byte { // so its sum is right
			b[recentblocks.OldestRev+recentblocks.RevSize+60] ^= 1
			sum := crc32.Checksum(append([]byte{b[0]}, b[5:]...), crc32.MakeTable(crc32.Castagnoli))
			binary.BigEndian.PutUint32(b[1:], sum)
			return b
		},
	}
	names := slices.Sorted(maps.Keys(damages))
	for i, name := range names {
		for _, active := range []bool{true, false} {
			t.Run(fmt.Sprint(name, " ", active), func(t *testing.T) {
				s, did := busyRepo(t, 30)
				ctx := t.Context()
				want := recordRows(t, s, did)
				if !active {
					if err := s.setRepoDeactivated(ctx, did, true); err != nil {
						t.Fatal(err)
					}
				}
				rev := repoRev(t, s, did)
				var events int64
				s.db.Client().Raw("SELECT MAX(seq) FROM event_records").Scan(&events)
				if i%2 == 0 { // they may have expired
					if err := s.db.Client().Exec("DELETE FROM event_records WHERE seq < ?", events).Error; err != nil {
						t.Fatal(err)
					}
				}
				packed, err := packRecent(ctx, s.db.Client(), did, 5+i*4, false, mrand.New(mrand.NewPCG(1, 0)))
				if err != nil || packed == 0 {
					t.Fatal(packed, err)
				}
				var row models.RecentBlocks
				if err := s.db.Client().Take(&row, "did = ?", did).Error; err != nil {
					t.Fatal(err)
				}
				content, err := recentblocks.Decode(row.Root, row.Data)
				if err != nil {
					t.Fatal(err)
				}
				size := recentblocks.Size(content.Entries)
				if err := s.db.Client().Exec("UPDATE recent_blocks SET data = ? WHERE did = ?", damages[name](row.Data[:size]), did).Error; err != nil {
					t.Fatal(err)
				}
				// Where the sum is right the count is, too.
				if !statusRefused(t, s, did) && name != "wrong when it was written" {
					t.Error("checkAccountStatus counts the blocks without the row's")
				}
				switch i % 3 {
				case 0:
					mustUnpackAll(t, s)
				case 1:
					mustApply(t, s, did, recentPost(OpTypeCreate, "after", "new"))
					want["app.bsky.feed.post/after"] = recordRows(t, s, did)["app.bsky.feed.post/after"]
				case 2:
					uncheck(t, s, did)
					if err := s.checkRepos(ctx); err != nil {
						t.Fatal(err)
					}
				}
				if got := recordRows(t, s, did); !maps.Equal(got, want) {
					t.Errorf("the table has %d records, want %d, or others", len(got), len(want))
				}
				checkWhole(t, s, did)
				now := repoRev(t, s, did)
				if now <= rev {
					t.Errorf("the repo is at %s after %s", now, rev)
				}
				// A client that had the repo as it was gets all of it.
				repo := getRepo(t, s, did)
				if repo.SinceFloor <= rev {
					t.Errorf("since_floor is %s, the rev was %s", repo.SinceFloor, rev)
				}
				var types []string
				if err := s.evtpersister.Playback(ctx, events, func(e *firehose.Event) error {
					switch {
					case e.RepoSync != nil:
						types = append(types, "sync")
					case e.RepoCommit != nil:
						types = append(types, "commit")
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				wantTypes := []string{"sync"}
				if i%3 == 1 {
					wantTypes = append(wantTypes, "commit")
				}
				if !active {
					wantTypes = nil
				}
				if !slices.Equal(types, wantTypes) {
					t.Errorf("events %v, want %v", types, wantTypes)
				}
				mustApply(t, s, did, recentPost(OpTypeCreate, "last", "x"))
				checkLinks(t, s, did)
			})
		}
	}
}

// A row that names another head than the repo's is an older version's leftover, and only
// goes. But if the repo's head is nowhere else, it's what the row names that is damaged. Then
// its blocks are still good, nobody may take them for lost, and the repo needs no new commit.
// If they can't be read either, or the row was damaged where it names the account and so has
// been removed, the repo gets one with all its records.
func TestRowThatNamesAnotherHead(t *testing.T) {
	const root = "UPDATE recent_blocks SET root = CAST(substr(root, 1, 20) || x'00' || substr(root, 22) AS BLOB) WHERE did = ?"
	damages := map[string]struct {
		how  []string
		kept bool // the blocks
	}{
		"root":          {[]string{root}, true},
		"root and data": {[]string{root, "UPDATE recent_blocks SET data = substr(data, 1, length(data) / 8) WHERE did = ?"}, false},
		"account":       {[]string{"DELETE FROM recent_blocks WHERE did = ?"}, false},
	}
	acts := map[string]func(t *testing.T, s *Server, did string){
		"a write": func(t *testing.T, s *Server, did string) {
			mustApply(t, s, did, recentPost(OpTypeCreate, "after", "new"))
		},
		"an import's beginning": func(t *testing.T, s *Server, did string) {
			defer s.lockRepoWrite(did)()
			if err := s.unpackRecentBlocks(t.Context(), s.db, did); err != nil {
				t.Fatal(err)
			}
		},
		"unpack-recent-blocks": func(t *testing.T, s *Server, did string) { mustUnpackAll(t, s) },
		"the background check": func(t *testing.T, s *Server, did string) {
			uncheck(t, s, did)
			if err := s.checkRepos(t.Context()); err != nil {
				t.Fatal(err)
			}
		},
		"gc-repos": func(t *testing.T, s *Server, did string) {
			res, err := RunRepoGcMigration(t.Context(), s.db.Client(), RepoGcOptions{Dids: []string{did}, Logger: discardLogger()})
			if err != nil || res[0].Err != nil {
				t.Fatal(err, res)
			}
		},
	}
	for damage, d := range damages {
		for name, act := range acts {
			t.Run(damage+", "+name, func(t *testing.T) {
				s, did := busyRepo(t, 20)
				mustPack(t, s, did, 30, false, 1)
				before, err := allBlocks(s.db.Client(), did)
				if err != nil {
					t.Fatal(err)
				}
				want, rev, head := recordRows(t, s, did), repoRev(t, s, did), currentRoot(t, s, did)
				for _, sql := range d.how {
					if err := s.db.Client().Exec(sql, did).Error; err != nil {
						t.Fatal(err)
					}
				}
				key, err := cidutil.CastKey(head.Bytes())
				if err != nil {
					t.Fatal(err)
				}
				if got, err := s.readBlocks(t.Context(), did, []cidutil.Key{key}); !errors.Is(err, recentblocks.ErrDamaged) {
					t.Errorf("getBlocks takes the head for missing: %d blocks, %v", len(got), err)
				}
				if !statusRefused(t, s, did) {
					t.Error("checkAccountStatus counts the blocks without the row's")
				}

				act(t, s, did)
				if damage == "account" && name == "unpack-recent-blocks" {
					// That has no trace of the account. Its next write has.
					mustApply(t, s, did, recentPost(OpTypeCreate, "after", "new"))
				}
				mustUnpackAll(t, s)
				got := recordRows(t, s, did)
				delete(got, "app.bsky.feed.post/after")
				if !maps.Equal(got, want) {
					t.Errorf("the repo has %d records, want %d, or others", len(got), len(want))
				}
				checkWhole(t, s, did)
				if name == "a write" || !d.kept {
					if now := repoRev(t, s, did); now <= rev {
						t.Errorf("the repo is at %s after %s", now, rev)
					}
				} else if after, err := allBlocks(s.db.Client(), did); err != nil || !reflect.DeepEqual(after, before) || repoRev(t, s, did) != rev {
					t.Errorf("the repo had %d blocks at %s, and has %d at %s, %v", len(before), rev, len(after), repoRev(t, s, did), err)
				}
				mustApply(t, s, did, recentPost(OpTypeCreate, "last", "x"))
				checkLinks(t, s, did)
				checkBlockCount(t, s, did)
			})
		}
	}
}

// Whatever bit of a row changes, also where it says whose it is, every reader gives what is
// right or an error, a write loses nothing, and nobody hears that an older version can be
// started while that one wouldn't find the repo.
func TestEachByteOfRow(t *testing.T) {
	s, did := busyRepo(t, 5)
	mustPack(t, s, did, 7, false, 1)
	attachStatusDID(t, s, &testAccount{Did: did, SigningKey: mustRepoActor(t, s, did).SigningKey}, did, "valid")
	client := s.db.Client()
	var was models.RecentBlocks
	if err := client.Take(&was, "did = ?", did).Error; err != nil {
		t.Fatal(err)
	}
	stored, err := allBlocks(client, did)
	if err != nil {
		t.Fatal(err)
	}
	var keys []cidutil.Key
	for _, b := range stored {
		key, err := cidutil.CastKey(b.Cid)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	records := recordRows(t, s, did)
	answer := func(c echo.Context, w *httptest.ResponseRecorder, h echo.HandlerFunc) (string, error) {
		c.Logger().SetOutput(io.Discard)
		if err := h(c); err != nil {
			return "", err
		}
		if w.Code != http.StatusOK {
			return "", errors.New(w.Body.String())
		}
		return w.Body.String(), nil
	}
	readers := map[string]func() (string, error){
		"getRepo": func() (string, error) {
			var b bytes.Buffer
			err := s.writeRepoCAR(t.Context(), &b, did, "")
			return b.String(), err
		},
		"getBlocks": func() (string, error) {
			blocks, err := s.readBlocks(t.Context(), did, keys)
			return fmt.Sprint(blocks), err // in the order of the keys
		},
		"checkAccountStatus": func() (string, error) {
			c, w := newRequestContext("GET", "/xrpc/com.atproto.server.checkAccountStatus", "", nil)
			c.Set("repo", mustRepoActor(t, s, did))
			return answer(c, w, s.handleServerCheckAccountStatus)
		},
	}
	for path := range records {
		collection, rkey, _ := strings.Cut(path, "/")
		readers["getRecord "+rkey] = func() (string, error) {
			c, w := newRequestContext("GET", "/xrpc/com.atproto.sync.getRecord?did="+did+"&collection="+collection+"&rkey="+rkey, "", nil)
			return answer(c, w, s.handleSyncGetRecord)
		}
	}
	want, refused := map[string]string{}, map[string]int{}
	for name, read := range readers {
		if want[name], err = read(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	var tables []string
	if err := client.Raw("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite%'").Scan(&tables).Error; err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := client.Exec(sql, args...).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range tables {
		exec("CREATE TABLE saved_" + table + " AS SELECT * FROM " + table)
	}
	// damage stores everything as it was, but for the row.
	damage := func(row models.RecentBlocks) {
		t.Helper()
		if err := client.Transaction(func(tx *gorm.DB) error {
			for _, table := range tables {
				if err := tx.Exec("DELETE FROM " + table).Error; err != nil {
					return err
				}
				if err := tx.Exec("INSERT INTO " + table + " SELECT * FROM saved_" + table).Error; err != nil {
					return err
				}
			}
			return tx.Exec("UPDATE recent_blocks SET did = ?, root = ?, data = ?", row.Did, row.Root, row.Data).Error
		}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(row models.RecentBlocks) {
		t.Helper()
		damage(row)
		for name, read := range readers {
			if got, err := read(); err != nil {
				refused[name]++
			} else if got != want[name] {
				t.Errorf("%s gives something else", name)
			}
		}
		mustUnpackAll(t, s)
		if got := recordRows(t, s, did); !maps.Equal(got, records) {
			t.Errorf("without the row there are %d records of %d, or others", len(got), len(records))
		}
		checkWhole(t, s, did)
		damage(row)
		mustApply(t, s, did, recentPost(OpTypeCreate, "after", "new"))
		mustUnpackAll(t, s)
		after := recordRows(t, s, did)
		if after["app.bsky.feed.post/after"] == "" {
			t.Error("the write is lost")
		}
		delete(after, "app.bsky.feed.post/after")
		if !maps.Equal(after, records) {
			t.Errorf("a write leaves %d records of %d, or others", len(after), len(records))
		}
		checkWhole(t, s, did)
	}

	check(was)
	if len(refused) > 0 {
		t.Fatalf("the row as it was is refused: %v", refused)
	}
	changes := 0
	for column, value := range map[string][]byte{"did": []byte(was.Did), "root": was.Root, "data": was.Data} {
		for i := range value {
			for bit := range 8 {
				if bit != i%8 && (column != "data" || i > 0) {
					continue // all 8 of the version, and one of any other byte
				}
				row, changed := was, bytes.Clone(value)
				changed[i] ^= 1 << bit
				switch column {
				case "did":
					row.Did = string(changed)
				case "root":
					row.Root = changed
				case "data":
					row.Data = changed
				}
				check(row)
				if changes++; t.Failed() {
					t.Fatalf("that was bit %d of byte %d of %s", bit, i, column)
				}
			}
		}
	}
	t.Logf("%d changes of a row of %d bytes, and the errors: %v", changes, len(was.Data), refused)
}

// A row that can't be read, and whose DID no account has, can be of a deleted account. It
// keeps nobody from going back unless a repo lacks its last commit, which the log names.
func TestUnreadableRowOfNobody(t *testing.T) {
	for name, run := range map[string]func(s *Server) (int64, error){
		"beside others": func(s *Server) (int64, error) { return s.unpackAll(t.Context(), false) },
		"the command":   func(s *Server) (int64, error) { return RunUnpackRecentBlocks(t.Context(), s.db.Client(), s.logger) },
	} {
		t.Run(name, func(t *testing.T) {
			s, did := busyRepo(t, 10)
			mustPack(t, s, did, 8, false, 1)
			other := s.createTestAccount(t, "bob.pds.test")
			s.seedGenesisRepo(t, other.Did, other.SigningKey)
			mustApply(t, s, other.Did, recentPost(OpTypeCreate, "one", "x"))
			mustPack(t, s, other.Did, 3, false, 1)
			if err := s.db.Client().Exec("UPDATE recent_blocks SET did = 'did:plc:nobody', data = substr(data, 1, 200) WHERE did = ?", did).Error; err != nil {
				t.Fatal(err)
			}
			unpack := func(want int64, says, not string) {
				t.Helper()
				log := &lockedBuffer{}
				s.logger = slog.New(slog.NewTextHandler(log, nil))
				if left, err := run(s); err != nil || left != want {
					t.Errorf("%d are left, want %d: %v", left, want, err)
				}
				if n := countRows(t, s, "SELECT COUNT(*) FROM recent_blocks WHERE did = 'did:plc:nobody'"); n != 1 {
					t.Error("the row that can't be read is gone")
				}
				if got := log.String(); !strings.Contains(got, says) || strings.Contains(got, not) {
					t.Errorf("it doesn't say %q, or it says %q:\n%s", says, not, got)
				}
			}
			unpack(1, "repos=1 dids=["+did+"]", "moved the last blocks of all accounts")
			checkWhole(t, s, other.Did)

			mustApply(t, s, did, recentPost(OpTypeCreate, "after", "new"))
			unpack(0, "No repo needs them", "repos=")
			checkWhole(t, s, did)
		})
	}
}

// If an account has come to the DID of a row that was to be given back, the row is its own.
func TestDontGiveAwayAnothersRow(t *testing.T) {
	s, did := busyRepo(t, 10)
	mustPack(t, s, did, 8, false, 1)
	other := s.createTestAccount(t, "bob.pds.test")
	s.seedGenesisRepo(t, other.Did, other.SigningKey)
	if err := s.unpackMisnamed(t.Context(), s.db, did, other.Did); err == nil {
		t.Error("it says that the row was given back")
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM recent_blocks"); n != 1 {
		t.Error("the row is gone")
	}
	checkWhole(t, s, did)

	// Who moves all rows leaves that one for the next time, and goes on.
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := s.db.Client().Exec(sql, args...).Error; err != nil {
			t.Fatal(err)
		}
	}
	mustApply(t, s, other.Did, recentPost(OpTypeCreate, "one", "x"))
	mustPack(t, s, other.Did, 3, false, 1)
	exec("CREATE TABLE bobs AS SELECT * FROM recent_blocks WHERE did = ?", other.Did)
	exec("DELETE FROM recent_blocks WHERE did = ?", other.Did)
	exec("UPDATE recent_blocks SET did = 'did:plc:damaged'")
	unlock := s.lockRepoWrite(did)
	type result struct {
		left int64
		err  error
	}
	done := make(chan result)
	go func() {
		left, err := s.unpackAll(t.Context(), false)
		done <- result{left, err}
	}()
	time.Sleep(200 * time.Millisecond) // it waits for the lock
	exec("DELETE FROM recent_blocks")
	exec("INSERT INTO recent_blocks (did, root, data) SELECT 'did:plc:damaged', root, data FROM bobs")
	unlock()
	if got := <-done; got.err != nil || got.left != 1 {
		t.Errorf("%d rows are left, want 1: %v", got.left, got.err)
	}
	mustUnpackAll(t, s)
	checkWhole(t, s, other.Did)
}

// The owner of a row with a damaged DID can write while its blocks are given back. That
// waits, as the write finds no row and makes a new commit out of the blocks that it found.
func TestGiveRowBackBesideWrite(t *testing.T) {
	s, did := busyRepo(t, 20)
	mustPack(t, s, did, 30, false, 1)
	records := recordRows(t, s, did)
	if err := s.db.Client().Exec("UPDATE recent_blocks SET did = 'did:plc:damaged'").Error; err != nil {
		t.Fatal(err)
	}
	unlock := s.lockRepoWrite(did)
	done := make(chan error)
	go func() {
		left, err := s.unpackAll(t.Context(), false)
		if left != 0 {
			err = errors.Join(err, fmt.Errorf("%d rows are left", left))
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Errorf("the row was given back beside a write: %v", err)
		close(done)
	case <-time.After(200 * time.Millisecond):
	}
	err := s.unpackRecentBlocks(t.Context(), s.db, did) // as every write begins
	unlock()
	if err = errors.Join(err, <-done); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM recent_blocks"); n != 0 {
		t.Errorf("%d rows are left", n)
	}
	if got := recordRows(t, s, did); !maps.Equal(got, records) {
		t.Errorf("there are %d records of %d, or others", len(got), len(records))
	}
	checkWhole(t, s, did)
	mustApply(t, s, did, recentPost(OpTypeCreate, "after", "new"))
	checkLinks(t, s, did)
}

// If the records can't make up for the row, everything stays as it is, for somebody to look
// at, and other accounts don't suffer.
func TestDamagedRowAndRecord(t *testing.T) {
	s, did := busyRepo(t, 10)
	other := s.createTestAccount(t, "bob.pds.test")
	s.seedGenesisRepo(t, other.Did, other.SigningKey)
	mustApply(t, s, other.Did, recentPost(OpTypeCreate, "one", "x"))
	mustPack(t, s, did, 8, false, 1)
	mustPack(t, s, other.Did, 8, false, 1)
	if err := s.db.Client().Exec("UPDATE recent_blocks SET data = substr(data, 1, length(data) / 3) WHERE did = ?", did).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Exec("UPDATE records SET value = x'a0' WHERE did = ?", did).Error; err != nil {
		t.Fatal(err)
	}
	before := getRepo(t, s, did)
	left, err := s.unpackAll(t.Context(), false)
	if err != nil || left != 1 {
		t.Fatalf("%d are left, %v", left, err)
	}
	checkLinks(t, s, other.Did)
	_, err = s.repoman.applyWrites(t.Context(), before, []Op{recentPost(OpTypeCreate, "after", "new")}, nil, nil)
	if !errors.Is(err, recentblocks.ErrDamaged) {
		t.Errorf("a write gives %v", err)
	}
	if after := getRepo(t, s, did); !reflect.DeepEqual(before, after) || countRows(t, s, "SELECT COUNT(*) FROM recent_blocks") != 1 {
		t.Error("something has changed")
	}
}

// While an import isn't finished, the records can be a mix of the old repo and the new one.
// No commit may be made of them, so the damaged row stays until the import is undone.
func TestDamagedRowDuringImport(t *testing.T) {
	s, did := busyRepo(t, 10)
	mustPack(t, s, did, 8, false, 1)
	exec := func(sql string) {
		t.Helper()
		if err := s.db.Client().Exec(sql, did).Error; err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE recent_blocks SET data = substr(data, 1, length(data) / 3) WHERE did = ?")
	exec("INSERT INTO unfinished_imports (did, switched) VALUES (?, FALSE)")
	before := getRepo(t, s, did)
	unpack := func() error {
		defer s.lockRepoWrite(did)()
		return s.unpackRecentBlocks(t.Context(), s.db, did)
	}
	if err := unpack(); !errors.Is(err, recentblocks.ErrDamaged) || !errors.Is(err, errRepoUnsettled) {
		t.Errorf("got %v", err)
	}
	if after := getRepo(t, s, did); !reflect.DeepEqual(before, after) || countRows(t, s, "SELECT COUNT(*) FROM recent_blocks") != 1 {
		t.Error("something has changed")
	}
	// Once it has the new repo's rows only, that is what the commit is made of.
	exec("UPDATE unfinished_imports SET switched = TRUE WHERE did = ?")
	if err := unpack(); err != nil {
		t.Fatal(err)
	}
	if after := getRepo(t, s, did); after.Rev <= before.Rev || countRows(t, s, "SELECT COUNT(*) FROM recent_blocks") != 0 {
		t.Error("the repo has no new commit")
	}
	mustApply(t, s, did, recentPost(OpTypeCreate, "after", "new"))
	checkLinks(t, s, did)
}

// The background moves rows while accounts write, are read and are deleted, stops when the
// server does, and goes on at the next start.
func TestUnpackAll(t *testing.T) {
	s, _ := busyRepo(t, 1)
	log := &lockedBuffer{}
	s.logger = slog.New(slog.NewTextHandler(log, nil))
	ctx := t.Context()
	var dids []string
	for i := range 150 {
		acct := s.createTestAccount(t, fmt.Sprintf("user%d.pds.test", i))
		s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
		for k := range 1 + i%4 {
			mustApply(t, s, acct.Did, recentPost(OpTypeCreate, fmt.Sprint("k", k), "x"), recentPost(OpTypeCreate, fmt.Sprint("l", k), fmt.Sprint(k)))
		}
		dids = append(dids, acct.Did)
		mustPack(t, s, acct.Did, 1+i%9, false, uint64(i))
	}
	stopped, stop := context.WithCancel(ctx)
	var moved atomic.Int64
	countStatements(t, s, func(sql string, _ int) int {
		if strings.HasPrefix(sql, "DELETE FROM recent_blocks") {
			if moved.Add(1) == 30 {
				stop()
			}
		}
		return 0
	})
	if _, err := s.unpackAll(stopped, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped: %v", err)
	}
	left := countRows(t, s, "SELECT COUNT(*) FROM recent_blocks")
	if left == 0 || left > 150 {
		t.Fatalf("%d of 150 are left after it was stopped", left)
	}
	if strings.Contains(log.String(), "moved the last blocks of all accounts") {
		t.Error("it says that it is done")
	}

	var others sync.WaitGroup
	for w := range 4 {
		others.Go(func() {
			for i := w; i < len(dids); i += 4 {
				did := dids[len(dids)-1-i]
				if err := s.writeRepoCAR(ctx, io.Discard, did, ""); err != nil {
					t.Errorf("getRepo: %v", err)
				}
				repo, err := s.getRepoActorByDid(ctx, did)
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := s.repoman.applyWrites(ctx, repo.Repo, []Op{recentPost(OpTypeCreate, "new", "x")}, nil, nil); err != nil {
					t.Error(err)
				}
			}
		})
	}
	mustUnpackAll(t, s)
	others.Wait()
	for _, did := range dids {
		checkLinks(t, s, did)
		checkWhole(t, s, did)
	}
	if n := strings.Count(log.String(), "moved the last blocks of all accounts"); n != 1 {
		t.Errorf("it says %d times that it is done: %s", n, log.String())
	}
	said := log.String()
	mustUnpackAll(t, s)
	if more := strings.TrimPrefix(log.String(), said); more != "" {
		t.Errorf("without any row it logs %s", more)
	}
}

// An import is the way out for an owner whose repo can't be read any more.
func TestImportOverDamagedRow(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprint("records lost ", lost), func(t *testing.T) {
			defer fatalFailure(t)
			mdb, done := newSeqRunner(t, "sqlite").open()
			defer done()
			w, a := importWorld(t, mdb)
			defer func() { w.stopEvts() }()
			ctx, op := t.Context(), mOp{A: 1, Seed: 11}
			mustPack(t, w.s, a.did, 8, false, 1)
			w.must(w.s.db.Exec(ctx, "UPDATE recent_blocks SET data = substr(data, 1, 100)", nil).Error, "damage the row")
			if lost {
				w.must(w.s.db.Exec(ctx, "UPDATE records SET value = x'a0'", nil).Error, "damage the records")
				if got := w.get("com.atproto.sync.getRepo", "did", a.did); got.code != 500 {
					t.Errorf("getRepo: %s", got)
				}
			} else {
				// The old repo has a new commit then, so the client has to send its own again.
				car, _ := w.importCAR(a, op)
				if got := w.session(ctx, a, importRequest(car)); got.code != 409 {
					t.Fatalf("import: %s", got)
				}
				repo := getRepo(t, w.s, a.did)
				a.root, a.rev, a.indexBehind = repomodel.CID(repo.Root), repo.Rev, true
				w.expectEvents(creationEvents(a.did)[2:3])
				w.checkAccount(a)
				a.indexBehind = false
			}
			w.importRepo(a, op, map[string]int{})
			if n := countRows(t, w.s, "SELECT COUNT(*) FROM recent_blocks"); n != 0 {
				t.Errorf("%d rows are left", n)
			}
			w.checkAll()
			w.setActive(a, true)
			w.quiet("put", single("put", 1, 2, 1)...)
			w.checkAll()
		})
	}
}

// If the server stops in the middle of an import, and what came before it had a row, the
// repo goes back to what that was.
func TestUndoneImportAfterRow(t *testing.T) {
	defer fatalFailure(t)
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w, a := importWorld(t, mdb)
	defer func() { w.stopEvts() }()
	ctx := t.Context()
	mustPack(t, w.s, a.did, 8, false, 1)
	w.must(w.s.db.Exec(ctx, "CREATE TRIGGER fail_import BEFORE UPDATE OF root ON repos BEGIN SELECT RAISE(ABORT, 'test failure'); END", nil).Error, "create trigger")
	car, _ := w.importCAR(a, mOp{A: 1, Seed: 11})
	if got := w.session(ctx, a, importRequest(car)); got.code != 500 {
		t.Fatalf("import: %s", got)
	}
	w.must(w.s.db.Exec(ctx, "DROP TRIGGER fail_import", nil).Error, "drop trigger")
	w.checkAll()
	w.quiet("put", single("put", 1, 2, 1)...)
	w.checkAll()
}

// The other things that need the commit or all of an account's rows.
func TestAccountWithRow(t *testing.T) {
	s, did := busyRepo(t, 10)
	ctx := t.Context()
	for _, off := range []bool{true, false} {
		mustPack(t, s, did, 7, false, 1)
		if err := s.setRepoDeactivated(ctx, did, off); err != nil {
			t.Fatal(err)
		}
		mustUnpackAll(t, s)
	}
	var synced *firehose.Event
	if err := s.evtpersister.Playback(ctx, 0, func(e *firehose.Event) error {
		if e.RepoSync != nil {
			synced = e
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if synced == nil || synced.RepoSync.Rev != repoRev(t, s, did) {
		t.Errorf("the activation sent %+v", synced)
	}

	mustPack(t, s, did, 7, false, 1)
	if err := s.deleteAccount(ctx, did, nil); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "SELECT (SELECT COUNT(*) FROM recent_blocks) + (SELECT COUNT(*) FROM blocks WHERE did = ?)", did); n != 0 {
		t.Errorf("%d rows of the account are left", n)
	}
}
