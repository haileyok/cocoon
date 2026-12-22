package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos/cbor"
	"github.com/mattn/go-sqlite3"
)

// TestGetRepoSendsTheStoredBlocks checks that getRepo sends every stored block
// of the repo once, the newest first, and on SQLite the commit before all. The repo has
// creates, updates and deletes across many commits, and a second account's
// blocks must not leak in.
func TestGetRepoSendsTheStoredBlocks(t *testing.T) {
	eachReadServer(t, testGetRepoSendsTheStoredBlocks)
}

func testGetRepoSendsTheStoredBlocks(t *testing.T, s *Server, acct *testAccount) {
	other := s.createTestAccount(t, "bob.pds.test")
	s.seedGenesisRepo(t, other.Did, other.SigningKey)
	for _, did := range []string{acct.Did, other.Did} {
		firehoseWrites(t, s, did)
		for i := range 40 {
			rk := fmt.Sprintf("3l3qo2vutsx%02d", i)
			mustApply(t, s, did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.like", Rkey: &rk, Record: typedRecord("app.bsky.feed.like", fmt.Sprint(i))})
		}
	}

	want := map[string]models.Block{}
	blocks, err := allBlocks(s.db.Client(), acct.Did)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) < 50 {
		t.Fatalf("only %d blocks; the repo is too small to test", len(blocks))
	}
	for _, b := range blocks {
		c, err := cbor.ParseCIDBytes(b.Cid)
		if err != nil {
			t.Fatal(err)
		}
		want[c.String()] = b
	}

	w := serve(s, "GET", "/xrpc/com.atproto.sync.getRepo?did="+acct.Did, "", nil)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/vnd.ipld.car" {
		t.Fatalf("getRepo: %d %v %.200s", w.Code, w.Header(), w.Body.String())
	}
	// The reader checks each block's bytes against its CID.
	root, cids := carBlocks(t, w.Body.Bytes())
	if head := toAtmos(t, currentRoot(t, s, acct.Did)).String(); root != head {
		t.Fatalf("root %s, want the head %s", root, head)
	}
	last := want[root].Rev
	if sqlite := s.db.Client().Dialector.Name() == "sqlite"; (sqlite && cids[0] != root) || want[cids[0]].Rev != last {
		t.Fatalf("the first block is %s of %s, want the commit, or on Postgres another block of %s", cids[0], want[cids[0]].Rev, last)
	}
	for _, c := range cids {
		b, ok := want[c]
		if !ok {
			t.Fatalf("%s is sent twice or is not the repo's", c)
		}
		delete(want, c)
		if b.Rev > last {
			t.Fatalf("%s of %s comes after one of %s", c, b.Rev, last)
		}
		last = b.Rev
	}
	if len(want) != 0 {
		t.Fatalf("%d blocks are missing", len(want))
	}
}

// writeHook passes writes to w, and runs fn once, just before write number at.
type writeHook struct {
	w     io.Writer
	at    int
	calls int
	fn    func()
}

func (h *writeHook) Write(p []byte) (int, error) {
	h.calls++
	if h.calls == h.at {
		h.fn()
	}
	return h.w.Write(p)
}

// A write that commits while writeRepoCAR is part way through its rows
// changes none of the rest: they come from the snapshot its one statement
// started on, so the CAR is the whole repo at the old head. This guards
// against reading the blocks in pages; the head read racing the block read
// is covered by handle_sync_get_repo_race_test.go.
func TestWriteRepoCARWriteMidRead(t *testing.T) {
	s, acct, collection := getRepoRaceServer(t)
	before := toAtmos(t, currentRoot(t, s, acct.Did))
	n := countBlocks(t, s, acct.Did)
	buf := new(bytes.Buffer)
	// The header is one write and each block three: fire as the block after
	// the first half starts.
	h := &writeHook{w: buf, at: 1 + 3*int(n/2) + 1, fn: func() {
		mustApply(t, s, acct.Did, Op{Type: OpTypeUpdate, Collection: collection, Rkey: strPtr("two"), Record: rmPostRecord("edited")})
	}}
	if err := s.writeRepoCAR(t.Context(), h, acct.Did, ""); err != nil {
		t.Fatal(err)
	}
	if h.calls < h.at {
		t.Fatal("hook never fired")
	}
	if toAtmos(t, currentRoot(t, s, acct.Did)) == before {
		t.Fatal("write did not land")
	}
	if r := verifyRepoCAR(t, buf.Bytes(), acct.SigningKey); r != before {
		t.Fatalf("CAR root %s, want the head when the read began, %s", r, before)
	}
}

// writeRepoCAR reads blocks in index order rather than sorting them, also on
// a single-account PDS whose statistics say repos has one row (where a join
// from repos to blocks sorts). With since it reads only the newer ones.
func TestRepoCARQueryPlan(t *testing.T) {
	s, acct, _ := getRepoRaceServer(t)
	if err := s.db.Exec(t.Context(), "ANALYZE", nil).Error; err != nil {
		t.Fatal(err)
	}
	for search, since := range map[string]string{"(did=?)": "", "(did=? AND rev>?)": "3l3qo2vutsx22"} {
		for _, recent := range []bool{true, false} {
			query, args := repoCARQuery(true, recent, acct.Did, since)
			plan := sqliteQueryPlan(t, s, query, args...)
			byRev := strings.Contains(plan, "SEARCH blocks USING INDEX idx_blocks_by_rev "+search) ||
				strings.Contains(plan, "SEARCH blocks USING COVERING INDEX idx_blocks_by_rev "+search)
			all := strings.Contains(plan, "idx_blocks_by_rev (did=?)")
			if strings.Contains(plan, "TEMP B-TREE") || !byRev || all != (since == "") {
				t.Errorf("getRepo query plan, want %s:\n%s", search, plan)
			}
		}
	}
}

// carBlocks returns a CAR's root and the CIDs of its blocks, in order.
func carBlocks(t *testing.T, car []byte) (root string, cids []string) {
	t.Helper()
	r, err := carutil.NewReader(bytes.NewReader(car))
	if err != nil {
		t.Fatalf("reading CAR: %v", err)
	}
	for {
		b, err := r.Next()
		if err == io.EOF {
			return r.Roots[0].String(), cids
		}
		if err != nil {
			t.Fatalf("reading CAR: %v", err)
		}
		cids = append(cids, b.CID.String())
	}
}

// fillRepo adds n blocks of 100 KB, older than all others, which no commit
// refers to.
func fillRepo(t *testing.T, s *Server, did string, n int) {
	t.Helper()
	blocks := make([]carutil.Block, n)
	for i := range blocks {
		data := append([]byte(fmt.Sprintf("%06d", i)), make([]byte, 100<<10)...)
		blocks[i] = carutil.Block{CID: cbor.ComputeCID(cbor.CodecRaw, data), Data: data}
	}
	if err := sqlite_blockstore.New(t.Context(), did, s.db).AtRev("2222222222222").PutMany(blocks); err != nil {
		t.Fatal(err)
	}
}

// A client that takes nothing does not hold up the read: the database is done
// with it while the CAR is still to be sent. An open read would keep SQLite's
// WAL growing for as long as the client likes.
func TestGetRepoReadDoesNotWaitForTheClient(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		fillRepo(t, s, acct.Did, 300) // more than a connection buffers
		srv := httptest.NewServer(s.echo)
		defer srv.Close()
		res, err := http.Get(srv.URL + "/xrpc/com.atproto.sync.getRepo?did=" + acct.Did)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		for deadline := time.Now().Add(10 * time.Second); readsOpen(t, s) > 0; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the read is still open while the client takes nothing")
			}
		}
		car, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if _, cids := carBlocks(t, car); int64(len(cids)) != countBlocks(t, s, acct.Did) {
			t.Fatalf("%d blocks, want %d", len(cids), countBlocks(t, s, acct.Did))
		}
	})
}

// A client that goes away ends the read.
func TestGetRepoClientGone(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		fillRepo(t, s, acct.Did, 300)
		ctx, cancel := context.WithCancel(t.Context())
		car := s.readAheads.start(ctx, func(ctx context.Context, w io.Writer) error { return s.writeRepoCAR(ctx, w, acct.Did, "") })
		if _, err := car.next(); err != nil {
			t.Fatal(err)
		}
		cancel()
		car.stop()
		if n := readsOpen(t, s); n != 0 {
			t.Fatalf("%d connections still in use", n)
		}
	})
}

// readsOpen is how many connections are in use, the driver's and those of exports.
func readsOpen(t *testing.T, s *Server) int {
	t.Helper()
	conns, err := s.db.Client().DB()
	if err != nil {
		t.Fatal(err)
	}
	n := conns.Stats().InUse
	if pool, ok := s.db.Client().ConnPool.(*db.SQLitePool); ok {
		n += pool.Streaming()
	}
	return n
}

// leaving is a client that goes away after so many writes.
type leaving int

func (n *leaving) Write(p []byte) (int, error) {
	if *n--; *n < 0 {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

// The connection of an export is free as soon as its client has left, and so is the old
// state of the database that it read.
func TestExportWhoseClientLeaves(t *testing.T) {
	s, did := busyRepo(t, 40)
	fillRepo(t, s, did, 300)
	for _, packed := range []bool{false, true} {
		if packed {
			mustPack(t, s, did, 10, false, 1)
		}
		for _, writes := range []int{0, 1, 5, 50, 500} {
			w := leaving(writes)
			if err := s.writeRepoCAR(t.Context(), &w, did, ""); !errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("after %d writes: %v", writes, err)
			}
			if n := readsOpen(t, s); n != 0 {
				t.Fatalf("after %d writes %d connections are still in use", writes, n)
			}
		}
	}
}

// An export that comes when as many run as have connections of their own doesn't wait for
// them. It goes through the driver, and sends the same.
func TestExportBesideManyOthers(t *testing.T) {
	s, did := busyRepo(t, 40)
	fillRepo(t, s, did, 3)
	large := append(make([]byte, 1100<<10), 1)
	if err := sqlite_blockstore.New(t.Context(), did, s.db).AtRev("2222222222222").PutMany([]carutil.Block{{CID: cbor.ComputeCID(cbor.CodecRaw, large), Data: large}}); err != nil {
		t.Fatal(err)
	}
	sinces, _ := sincesOf(t, s, did)
	export := func(since string, own bool) []byte {
		t.Helper()
		pool, conns := s.db.Client().ConnPool.(*db.SQLitePool), 0
		var b bytes.Buffer
		if err := s.writeRepoCAR(t.Context(), &writeHook{w: &b, at: 5, fn: func() { conns = pool.Stats().InUse }}, did, since); err != nil {
			t.Fatal(err)
		}
		// With another since, the row of recent blocks can be all it needs.
		if got := conns == 0; since == "" && got != own {
			t.Errorf("since %q the driver has %d connections in use; one of its own: %v", since, conns, own)
		}
		return b.Bytes()
	}
	for _, packed := range []bool{false, true} {
		if packed {
			mustPack(t, s, did, 10, false, 1)
		}
		var want [][]byte
		for _, since := range sinces {
			want = append(want, export(since, true))
		}
		var others []*sqliteread.Stream
		for range db.Streams {
			other, err := s.db.ReadStream(t.Context(), repoCARStreams[carForm{}], did, did)
			if err != nil || other == nil {
				t.Fatal(other, err)
			}
			others = append(others, other)
		}
		for i, since := range sinces {
			if !bytes.Equal(export(since, false), want[i]) {
				t.Errorf("since %q it sends something else", since)
			}
		}
		for _, other := range others {
			other.Close()
		}
	}
	if n := readsOpen(t, s); n != 0 {
		t.Errorf("%d connections still in use", n)
	}
}

// When reading fails after part of the repo was sent, the client must not take
// what it got for all of it: the transfer breaks off instead of ending.
func TestGetRepoFailureMidwayBreaksTheTransfer(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		fillRepo(t, s, acct.Did, 300)
		// Postgres shows only at the end that the head is missing. SQLite shows
		// it at once, so there the last row is larger than it may read.
		if s.db.Client().Dialector.Name() == "sqlite" {
			if err := s.db.Exec(t.Context(), "UPDATE blocks SET value = zeroblob(400000) WHERE rowid = (SELECT MAX(rowid) FROM blocks WHERE rev = '2222222222222')", nil).Error; err != nil {
				t.Fatal(err)
			}
			s.db.Client().ConnPool.(*db.SQLitePool).ReadThroughDriver() // it has the limit; see the next test for the other way
			pool, err := s.db.Client().DB()
			if err != nil {
				t.Fatal(err)
			}
			pool.SetMaxOpenConns(1)
			conn, err := pool.Conn(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err := conn.Raw(func(c any) error {
				c.(sqliteConn).SetLimit(sqlite3.SQLITE_LIMIT_LENGTH, 200000)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			conn.Close()
		} else if err := s.db.Exec(t.Context(), "DELETE FROM blocks WHERE cid = (SELECT root FROM repos WHERE did = ?)", nil, acct.Did).Error; err != nil {
			t.Fatal(err)
		}
		wantBrokenTransfer(t, s, acct.Did)
	})
}

// The same if a page can't be read.
func TestGetRepoOfDamagedFileBreaksTheTransfer(t *testing.T) {
	s, acct, _ := getRepoRaceServer(t)
	fillRepo(t, s, acct.Did, 300)
	var file string
	if err := s.db.Raw(t.Context(), "SELECT file FROM pragma_database_list WHERE name = 'main'", nil).Scan(&file).Error; err != nil || file == "" {
		t.Fatal(file, err)
	}
	if err := s.db.Exec(t.Context(), "PRAGMA wal_checkpoint(TRUNCATE)", nil).Error; err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	// The blocks that were written last are sent last.
	if err := os.Truncate(file, info.Size()-3<<20); err != nil {
		t.Fatal(err)
	}
	wantBrokenTransfer(t, s, acct.Did)
}

func wantBrokenTransfer(t *testing.T, s *Server, did string) {
	t.Helper()
	s.echo.Use(compress) // as in the server; what it has to send, it must not finish
	srv := httptest.NewServer(s.echo)
	defer srv.Close()
	res, err := http.Get(srv.URL + "/xrpc/com.atproto.sync.getRepo?did=" + did)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if !res.Uncompressed {
		t.Fatal("the CAR was not sent compressed")
	}
	n, err := io.Copy(io.Discard, res.Body)
	if res.StatusCode != http.StatusOK || n == 0 || err == nil {
		t.Fatalf("status %d, %d bytes, then %v; want a transfer that breaks", res.StatusCode, n, err)
	}
}

// With since, getRepo sends the blocks written after that rev. Together with
// what the caller had they are the whole repo.
func TestGetRepoSince(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		const collection = "app.bsky.feed.post"
		get := func(since string) (string, []string) {
			t.Helper()
			w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did+"&since="+since, "", nil)
			if w.Code != http.StatusOK || w.Header().Get("Content-Type") != carType {
				t.Fatalf("since=%s: %d %s", since, w.Code, w.Body.String())
			}
			return carBlocks(t, w.Body.Bytes())
		}
		var ops []Op
		for i := range 60 {
			ops = append(ops, Op{Type: OpTypeCreate, Collection: collection, Rkey: strPtr(fmt.Sprintf("r%03d", i)), Record: rmPostRecord(fmt.Sprint(i))})
		}
		mustApply(t, s, acct.Did, ops...)
		_, had := get("")
		since := repoRev(t, s, acct.Did)
		mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: collection, Rkey: strPtr("new"), Record: rmPostRecord("new")})
		mustApply(t, s, acct.Did, Op{Type: OpTypeUpdate, Collection: collection, Rkey: strPtr("r030"), Record: rmPostRecord("edited")})
		head := toAtmos(t, currentRoot(t, s, acct.Did)).String()

		root, all := get("")
		_, newer := get(since)
		have := map[string]bool{}
		for _, c := range append(had, newer...) {
			have[c] = true
		}
		for _, c := range all {
			if !have[c] {
				t.Errorf("%s is neither in what the caller had nor in what is newer", c)
			}
		}
		// Two records, a commit, and the nodes on the way to them.
		if root != head || newer[0] != head && s.db.Client().Dialector.Name() == "sqlite" || len(newer) < 4 || len(newer) > 20 {
			t.Errorf("since=%s: root %s, %d blocks of %d; the head is %s", since, root, len(newer), len(all), head)
		}

		// At the head, or beyond, nothing is newer.
		for _, rev := range []string{repoRev(t, s, acct.Did), "7zzzzzzzzzzzz"} {
			if root, cids := get(rev); root != head || len(cids) != 0 {
				t.Errorf("since=%s: root %s and %d blocks, want only the head %s", rev, root, len(cids), head)
			}
		}
		if w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did+"&since=yesterday", "", nil); w.Code != http.StatusBadRequest {
			t.Errorf("since=yesterday: %d %.200s", w.Code, w.Body.String())
		}
	})
}

// Cocoon used to store blocks with the time they were written instead of their
// commit's rev. In a repo whose revs ran ahead of the clock, as they can after
// an import, the newer blocks then look older than a rev that lacks them. They
// must not be left out, also once this version has added a commit of its own.
func TestGetRepoSinceCoversBlocksOfOlderVersions(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		create := func(rkey string) string {
			t.Helper()
			mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &rkey, Record: rmPostRecord(rkey)})
			return repoRev(t, s, acct.Did)
		}
		get := func(since string) []string {
			t.Helper()
			w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+acct.Did+"&since="+since, "", nil)
			if w.Code != http.StatusOK {
				t.Fatalf("since=%s: %d %s", since, w.Code, w.Body.String())
			}
			_, cids := carBlocks(t, w.Body.Bytes())
			return cids
		}
		for i := range 60 {
			create(fmt.Sprintf("r%03d", i))
		}
		first := create("first")
		second := create("second") // by an older version
		for _, stmt := range []string{
			"UPDATE blocks SET rev = '3222222222222' WHERE did = ? AND rev > ?",
			"UPDATE repos SET written_rev = ? WHERE did = ?", // it left this behind
		} {
			args := []any{acct.Did, first}
			if strings.Contains(stmt, "written_rev") {
				args = []any{first, acct.Did}
			}
			if err := s.db.Exec(t.Context(), stmt, nil, args...).Error; err != nil {
				t.Fatal(err)
			}
		}
		if err := s.migratePublicBlobIndexes(t.Context()); err != nil { // this version starts
			t.Fatal(err)
		}
		third := create("third")
		if err := s.migratePublicBlobIndexes(t.Context()); err != nil {
			t.Fatal(err)
		}
		create("fourth")
		all := get("")
		if got := get(first); len(got) != len(all) {
			t.Errorf("since a rev of an older version: %d blocks, want all %d", len(got), len(all))
		}
		for _, since := range []string{second, third} {
			if got := get(since); len(got) < 2 || len(got) > 20 {
				t.Errorf("since=%s: %d blocks of %d, want only the new ones", since, len(got), len(all))
			}
		}
	})
}
