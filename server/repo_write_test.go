package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	mrand "math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// countStatements adds up what count returns for every statement and the number
// of its arguments.
func countStatements(t *testing.T, s *Server, count func(sql string, args int) int) *atomic.Int64 {
	t.Helper()
	n := new(atomic.Int64)
	cb := watched(s.db.Client()).Callback()
	add := func(tx *gorm.DB) { n.Add(int64(count(tx.Statement.SQL.String(), len(tx.Statement.Vars)))) }
	if err := errors.Join(cb.Row().After("gorm:row").Register("test:count", add), cb.Raw().After("gorm:raw").Register("test:count", add)); err != nil {
		t.Fatal(err)
	}
	return n
}

func getRepo(t *testing.T, s *Server, did string) models.Repo {
	t.Helper()
	var r models.Repo
	if err := s.db.Client().First(&r, "did = ?", did).Error; err != nil {
		t.Fatal(err)
	}
	return r
}

func repeatedRows(t *testing.T, s *Server, did string) map[cbor.CID]int32 {
	t.Helper()
	var rows []models.RepeatedRecord
	if err := s.db.Client().Find(&rows, "did = ?", did).Error; err != nil {
		t.Fatal(err)
	}
	out := map[cbor.CID]int32{}
	for _, r := range rows {
		c, err := cbor.ParseCIDBytes(r.Cid)
		if err != nil {
			t.Fatal(err)
		}
		out[c] = int32(r.Links)
	}
	return out
}

func uncheck(t *testing.T, s *Server, did string) {
	t.Helper()
	if err := s.db.Client().Exec("UPDATE repos SET checked_rev = '' WHERE did = ?", did).Error; err != nil {
		t.Fatal(err)
	}
}

// storedLinks reads the repo at its head and returns its tree nodes, the number
// of keys of each record and the number of links to each block.
func storedLinks(t *testing.T, s *Server, did string) (nodes map[cbor.CID]bool, keys, links repocore.LeafRefs) {
	t.Helper()
	bs := sqlite_blockstore.NewReadOnly(t.Context(), did, s.db)
	root, err := cbor.ParseCIDBytes(getRepo(t, s, did).Root)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := repocore.ReadCommit(bs, root)
	if err != nil {
		t.Fatal(err)
	}
	nodes, keys, links = map[cbor.CID]bool{}, repocore.LeafRefs{}, repocore.LeafRefs{root: 1}
	if err := repocore.WalkNodes(bs, commit.Data, func(c cbor.CID) {
		nodes[c] = true
		links[c]++
	}, func(_ string, c cbor.CID) {
		keys[c]++
		links[c]++
	}); err != nil {
		t.Fatalf("the tree can't be read: %v", err)
	}
	return nodes, keys, links
}

// checkLinks checks that the account has the blocks that its repo links and no
// others, and that repeated_records has those with several links.
func checkLinks(t *testing.T, s *Server, did string) {
	t.Helper()
	_, _, links := storedLinks(t, s, did)
	blocks, err := allBlocks(s.db.Client(), did)
	if err != nil {
		t.Fatal(err)
	}
	stored := map[cbor.CID]bool{}
	for _, b := range blocks {
		c, err := cbor.ParseCIDBytes(b.Cid)
		if err != nil {
			t.Fatal(err)
		}
		stored[c] = true
		if links[c] == 0 {
			t.Errorf("block %s has no link and wasn't deleted", c)
		}
	}
	for c := range links {
		if !stored[c] {
			t.Errorf("block %s has %d links and is missing", c, links[c])
		}
	}
	if repo := getRepo(t, s, did); repo.CheckedRev != repo.Rev {
		t.Errorf("rev %s was checked at %q", repo.Rev, repo.CheckedRev)
	}
	if got, want := repeatedRows(t, s, did), repeatedLinks(links); !maps.Equal(got, want) {
		t.Errorf("repeated_records has %v, want %v", got, want)
	}
}

// A client can't have the whole repo read again and again: a write that commits
// nothing stores that it was read, however the write ended, and nothing else.
func TestWholeRepoIsReadOnce(t *testing.T) {
	big := strings.Repeat("x", 900_000)
	postOp := func(typ OpType, key string, rec *MarshalableMap) Op {
		return Op{Type: typ, Collection: "app.bsky.feed.post", Rkey: &key, Record: rec}
	}
	for name, tc := range map[string]struct {
		writes    []Op
		authorize func(string, string) error
		fail      bool // storing the commit fails
		gone      bool // the client is, once the repo was read
		ok        bool
	}{
		"exists":       {writes: []Op{postOp(OpTypeCreate, "one", rmPostRecord("x"))}},
		"missing":      {writes: []Op{postOp(OpTypeUpdate, "none", rmPostRecord("x"))}},
		"stale swap":   {writes: []Op{{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("one"), Record: rmPostRecord("x"), SwapRecord: &repoSwap{absent: true}}}},
		"not allowed":  {writes: []Op{postOp(OpTypeUpdate, "one", rmPostRecord("x"))}, authorize: func(string, string) error { return errors.New("no") }},
		"too big":      {writes: []Op{postOp(OpTypeCreate, "a", rmPostRecord(big+"a")), postOp(OpTypeCreate, "b", rmPostRecord(big+"b")), postOp(OpTypeCreate, "c", rmPostRecord(big+"c"))}},
		"not stored":   {writes: []Op{postOp(OpTypeCreate, "new", rmPostRecord("x"))}, fail: true},
		"client gone":  {writes: []Op{postOp(OpTypeCreate, "new", rmPostRecord("x"))}, gone: true},
		"same content": {writes: []Op{postOp(OpTypeUpdate, "one", rmPostRecord("same"))}, ok: true},
	} {
		t.Run(name, func(t *testing.T) {
			s, did := newApplyWritesServer(t)
			var fill []Op
			for i := range 200 {
				fill = append(fill, postOp(OpTypeCreate, fmt.Sprintf("%03d", i), rmPostRecord("same")))
			}
			mustApply(t, s, did, fill...)
			for _, key := range []string{"one", "two", "three"} {
				mustApply(t, s, did, postOp(OpTypeCreate, key, rmPostRecord("same")))
			}
			if err := s.db.Client().Exec("DELETE FROM repeated_records").Error; err != nil {
				t.Fatal(err)
			}
			uncheck(t, s, did)
			if tc.fail {
				if err := s.db.Client().Exec("CREATE TRIGGER fail BEFORE INSERT ON records BEGIN SELECT RAISE(ABORT, 'no'); END").Error; err != nil {
					t.Fatal(err)
				}
			}
			before := importState(t, s, did)
			lookups := countStatements(t, s, func(sql string, args int) int {
				if strings.HasPrefix(sql, blockQueries[0].SQL()[:40]) && strings.Contains(sql, "cid IN") {
					return args - 1
				}
				return 0
			})
			for range 3 {
				ctx, cancel := context.WithCancel(t.Context())
				authorize := tc.authorize
				if tc.gone {
					authorize = func(string, string) error { cancel(); return nil }
				}
				writes := slices.Clone(tc.writes)
				if _, err := s.repoman.applyWritesSkipNoop(ctx, mustRepoActor(t, s, did).Repo, writes, nil, authorize); (err == nil) != tc.ok {
					t.Fatalf("the write ended with %v", err)
				}
				cancel()
			}
			nodes, _, _ := storedLinks(t, s, did)
			if n := int(lookups.Load()); n < len(nodes)/2 || n > len(nodes)*3/2 {
				t.Errorf("%d nodes of a tree of %d were looked up, want each about once", n, len(nodes))
			}
			if !reflect.DeepEqual(before, importState(t, s, did)) {
				t.Error("a write that committed nothing changed more than checked_rev")
			}
			checkLinks(t, s, did)
		})
	}
}

// What was found out about one commit isn't stored once there is another.
func TestCheckOfOlderCommitIsDropped(t *testing.T) {
	s, did := newApplyWritesServer(t)
	for _, key := range []string{"one", "two"} {
		mustApply(t, s, did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &key, Record: rmPostRecord("same")})
	}
	repo := getRepo(t, s, did)
	root, err := cbor.ParseCIDBytes(repo.Root)
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.repoman.openForWrite(t.Context(), repo, root, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, s, did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("three"), Record: rmPostRecord("same")})
	for _, checked := range []bool{true, false} {
		if !checked {
			uncheck(t, s, did)
		}
		repo, rows := getRepo(t, s, did), repeatedRows(t, s, did)
		if err := s.repoman.saveCheck(t.Context(), did, old); err != nil {
			t.Fatal(err)
		}
		if got := getRepo(t, s, did); !reflect.DeepEqual(got, repo) || !maps.Equal(repeatedRows(t, s, did), rows) {
			t.Errorf("checked %t: an older commit's check changed %+v and %v to %+v and %v", checked, repo, rows, got, repeatedRows(t, s, did))
		}
	}
}

// Failing to store that a repo was checked doesn't change the answer.
func TestFailedCheckKeepsAnswer(t *testing.T) {
	s, did := newApplyWritesServer(t)
	key := "one"
	create := Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &key, Record: rmPostRecord("x")}
	mustApply(t, s, did, create)
	write := func() ([]ApplyWriteResult, error) {
		uncheck(t, s, did)
		return s.repoman.applyWrites(t.Context(), mustRepoActor(t, s, did).Repo, []Op{create}, nil, nil)
	}
	_, want := write()
	if want == nil || getRepo(t, s, did).CheckedRev == "" {
		t.Fatalf("the write was not refused or stored no check: %v", want)
	}
	if err := s.db.Client().Exec("CREATE TRIGGER fail BEFORE UPDATE OF checked_rev ON repos WHEN NEW.checked_rev <> '' BEGIN SELECT RAISE(ABORT, 'no'); END").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := write(); err == nil || err.Error() != want.Error() || reflect.TypeOf(err) != reflect.TypeOf(want) {
		t.Errorf("got %v, want %v", err, want)
	}
	if got := getRepo(t, s, did).CheckedRev; got != "" {
		t.Errorf("the failed check was stored: %q", got)
	}
}

// An imported record can have the bytes of one of the repo's tree nodes, of now or
// of later. Its block is still needed when one of the two goes.
func TestRecordsThatAreTreeNodes(t *testing.T) {
	eachDatabase(t, func(t *testing.T, backend string, newServer func(*testing.T) *Server) {
		seeds := uint64(12)
		if backend == "postgres" {
			seeds = 4
		}
		recordsThatAreTreeNodes(t, seeds, newServer, nil)
	})
}

// The same if a later version had the repo before each write: a node is in its row of
// recent blocks and its record in blocks, or both are in the row.
func TestRecentRecordsThatAreTreeNodes(t *testing.T) {
	both := 0
	recordsThatAreTreeNodes(t, 24, newTestServer, func(t *testing.T, s *Server, did string, r *mrand.Rand) {
		if _, err := packRecent(t.Context(), s.db.Client(), did, r.IntN(60), false, r); err != nil {
			t.Fatal(err)
		}
		both += countRows(t, s, "SELECT COUNT(*) FROM recent_blocks r, blocks b WHERE r.did = ? AND b.did = r.did AND instr(r.data, b.cid) > 0", did)
	})
	if both == 0 {
		t.Error("no block was in both places")
	}
	t.Log(both, "blocks were in both places")
}

// eachDatabase runs a test with servers on SQLite and on PostgreSQL.
func eachDatabase(t *testing.T, run func(t *testing.T, backend string, newServer func(*testing.T) *Server)) {
	eachBackend(t, func(t *testing.T, backend string) {
		newServer := newTestServer
		if backend == "postgres" {
			m, err := newModelPostgres(t)
			if err != nil {
				t.Fatal(err)
			}
			newServer = func(t *testing.T) *Server {
				s := newTestServer(t)
				if err := m.empty(); err != nil {
					t.Fatal(err)
				}
				s.db, s.evtpersister = m.wrap(), &DbPersister{Db: m.gdb}
				return s
			}
		}
		run(t, backend, newServer)
	})
}

func recordsThatAreTreeNodes(t *testing.T, seeds uint64, newServer func(*testing.T) *Server, before func(t *testing.T, s *Server, did string, r *mrand.Rand)) {
	seen := map[string]int{}
	for seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { testRecordsThatAreTreeNodes(t, newServer(t), seed, seen, before) })
	}
	for _, want := range []string{"both", "node goes first", "record goes first", "record becomes a node", "both go"} {
		if seen[want] == 0 {
			t.Errorf("no write reached %q: %v", want, seen)
		}
	}
	t.Log(seen)
}

func testRecordsThatAreTreeNodes(t *testing.T, s *Server, seed uint64, seen map[string]int, before func(t *testing.T, s *Server, did string, r *mrand.Rand)) {
	r2 := mrand.New(mrand.NewPCG(seed, 2))
	r := mrand.New(mrand.NewPCG(seed, 1))
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)

	const posts, nodes = "app.bsky.feed.post", "com.example.node"
	// A key above all posts and high up in the tree, so that nodes of posts alone
	// don't depend on what comes after it.
	fence := ""
	for i := 0; fence == ""; i++ {
		if key := fmt.Sprintf("z%d", i); repomodel.KeyHeight(posts+"/"+key) >= 5 {
			fence = key
		}
	}
	keys := []string{fence}
	for i := range 40 {
		keys = append(keys, fmt.Sprintf("k%02d", i))
	}
	var steps [][]Op
	there := map[string]bool{}
	for _, key := range keys[:21] {
		there[key] = true
	}
	for range 40 {
		var step []Op
		for range 1 + r.IntN(3) {
			key := keys[1+r.IntN(len(keys)-1)]
			op := Op{Type: OpTypeCreate, Collection: posts, Rkey: &key, Record: rmPostRecord(fmt.Sprint(r.IntN(3)))}
			if there[key] {
				op.Type = OpTypeUpdate
				if r.IntN(3) > 0 {
					op.Type, op.Record = OpTypeDelete, nil
				}
			}
			there[key] = op.Type != OpTypeDelete
			step = append(step, op)
		}
		steps = append(steps, step)
	}

	setUp := func(handle string, extra [][]byte) string {
		acct := s.createTestAccount(t, handle)
		s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
		base := mst.NewMemBlockStore()
		bs := recording_blockstore.New(base)
		tree := mst.NewTree(bs)
		put := func(path string, data []byte) {
			c := cbor.ComputeCID(cbor.CodecDagCBOR, data)
			if err := errors.Join(bs.PutBlock(c, data), tree.Insert(path, c)); err != nil {
				t.Fatal(err)
			}
		}
		for i, key := range keys[:21] {
			var data bytes.Buffer
			if err := rmPostRecord(fmt.Sprint(i % 3)).MarshalCBOR(&data); err != nil {
				t.Fatal(err)
			}
			put(posts+"/"+key, data.Bytes())
		}
		for i, data := range extra {
			put(fmt.Sprintf("%s/n%03d", nodes, i), data)
			if i%3 == 0 {
				put(fmt.Sprintf("%s/m%03d", nodes, i), data)
			}
		}
		key, err := atcrypto.ParsePrivateK256(acct.SigningKey)
		if err != nil {
			t.Fatal(err)
		}
		commit, data, err := repocore.CommitTree(bs, tree, acct.Did, "3kaaaaaaaaa22", key)
		if err != nil {
			t.Fatal(err)
		}
		car, err := repocore.CommitCAR(bs, commit, data, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if code, body := callImportRepo(t, s, acct, bytes.NewReader(car)); code != 200 {
			t.Fatalf("import: %d %s", code, body)
		}
		return acct.Did
	}

	// Learn the nodes of all steps from an account without such records.
	var extra [][]byte
	known := map[cbor.CID]bool{}
	learn := func(did string) {
		bs := sqlite_blockstore.NewReadOnly(t.Context(), did, s.db)
		found, _, _ := storedLinks(t, s, did)
		for c := range found {
			if !known[c] {
				known[c] = true
				data, err := bs.GetBlock(c)
				if err != nil {
					t.Fatal(err)
				}
				extra = append(extra, data)
			}
		}
	}
	first := setUp("learn.pds.test", nil)
	learn(first)
	for _, step := range steps {
		mustApply(t, s, first, slices.Clone(step)...)
		learn(first)
	}

	did := setUp("nodes.pds.test", extra)
	wholes := countStatements(t, s, func(sql string, args int) int {
		if strings.HasPrefix(sql, "DELETE FROM repeated_records WHERE did = ") && args == 1 {
			return 1
		}
		return 0
	})
	for i, step := range steps {
		step = slices.Clone(step)
		oldNodes, oldKeys, _ := storedLinks(t, s, did)
		for range r.IntN(8) {
			key := fmt.Sprintf("%c%03d", "nnnm"[r.IntN(4)], r.IntN(len(extra)))
			if slices.ContainsFunc(step, func(op Op) bool { return *op.Rkey == key }) || !recordExists(t, s, did, nodes, key) {
				continue
			}
			op := Op{Type: OpTypeDelete, Collection: nodes, Rkey: &key}
			if r.IntN(4) == 0 {
				op.Type, op.Record = OpTypeUpdate, &MarshalableMap{"$type": nodes}
			}
			step = append(step, op)
		}
		whole := r.IntN(10) == 0
		if whole {
			uncheck(t, s, did)
		}
		if before != nil {
			before(t, s, did, r2)
		}
		was := wholes.Load()
		mustApply(t, s, did, step...)
		if n := wholes.Load() - was; i > 0 && n > 0 != whole {
			t.Errorf("step %d: the whole tree was read %d times", i, n)
		}
		checkLinks(t, s, did)
		if t.Failed() {
			t.Fatalf("after step %d of %d, whole %t", i, len(steps), whole)
		}
		nowNodes, nowKeys, _ := storedLinks(t, s, did)
		for c := range known {
			wasBoth, node, keys := oldNodes[c] && oldKeys[c] > 0, nowNodes[c], nowKeys[c] > 0
			switch {
			case node && keys && !oldNodes[c]:
				seen["record becomes a node"]++
			case node && keys:
				seen["both"]++
			case wasBoth && keys:
				seen["node goes first"]++
			case wasBoth && node:
				seen["record goes first"]++
			case wasBoth:
				seen["both go"]++
			}
		}
	}
}

// The same in a repo that had to be repaired: a record with the bytes of a node of
// the repaired tree keeps the block when the node goes, and the other way round.
func TestRecordThatIsANodeOfARepairedTree(t *testing.T) {
	const posts, record = "app.bsky.feed.post", "com.example.node/n"
	for _, goes := range []string{"node", "record"} {
		t.Run(goes+" goes", func(t *testing.T) {
			s, acct := newRepairServer(t)
			l := newLegacyCocoon(t, s, acct)
			// High up in the tree, so that nodes of the keys before it don't depend on
			// those after it. The repair drops the last record, for its key.
			fence := ""
			for i := 0; fence == ""; i++ {
				if key := fmt.Sprintf("%s/z%d", posts, i); repomodel.KeyHeight(key) >= 5 {
					fence = key
				}
			}
			writes := []legacyWrite{{path: fence, record: post("fence")}, {path: "bad coll/x", record: post("bad")}}
			for i := range 40 {
				writes = append(writes, legacyWrite{path: fmt.Sprintf("%s/k%02d", posts, i), record: post(fmt.Sprint(i))})
			}
			l.apply(writes...)

			bs := sqlite_blockstore.NewReadOnly(t.Context(), acct.Did, s.db)
			nodes, _, _ := storedLinks(t, s, acct.Did)
			var node cbor.CID
			inNode := "" // one of its keys
			for c := range nodes {
				var keys []string
				if err := repocore.WalkNodes(bs, c, nil, func(key string, _ cbor.CID) { keys = append(keys, key) }); err != nil {
					t.Fatal(err)
				}
				if slices.Max(keys) < fence {
					node, inNode = c, keys[0]
				}
			}
			data, err := bs.GetBlock(node)
			if err != nil {
				t.Fatal(err)
			}
			asRecord, err := lexdata.DecodeCBOR(data)
			if err != nil {
				t.Fatal(err)
			}
			l.apply(legacyWrite{path: record, record: asRecord})

			mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "com.example.z", Rkey: strPtr("repairs"), Record: &MarshalableMap{"$type": "com.example.z"}})
			if check, _ := headCheck(t, s, acct.Did); check.NeedsRepair() {
				t.Fatalf("not repaired: %v", check.Problems())
			}
			if nodes, keys, _ := storedLinks(t, s, acct.Did); !nodes[node] || keys[node] != 1 {
				t.Fatalf("after the repair %s is a node: %t, and the record of %d keys", node, nodes[node], keys[node])
			}

			gone := record
			if goes == "node" {
				gone = inNode
			}
			coll, key, _ := strings.Cut(gone, "/")
			mustApply(t, s, acct.Did, Op{Type: OpTypeDelete, Collection: coll, Rkey: &key})
			nodes, keys, links := storedLinks(t, s, acct.Did)
			if nodes[node] != (goes == "record") || (keys[node] > 0) != (goes == "node") {
				t.Fatalf("%s is a node: %t, and the record of %d keys", node, nodes[node], keys[node])
			}
			for c := range links {
				if _, err := bs.GetBlock(c); err != nil {
					t.Errorf("block %s has %d links: %v", c, links[c], err)
				}
			}
		})
	}
}

func recordExists(t *testing.T, s *Server, did, coll, key string) bool {
	t.Helper()
	var n int64
	if err := s.db.Client().Model(&models.Record{}).Where("did = ? AND nsid = ? AND rkey = ?", did, coll, key).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// A write that doesn't need a missing node succeeds, and takes nothing that the
// node links. One that does need it fails, changes nothing and logs which block is
// missing.
func TestWriteToRepoWithMissingNode(t *testing.T) {
	const posts = "app.bsky.feed.post"
	s, did := newApplyWritesServer(t)
	var ops []Op
	for i := range 60 {
		ops = append(ops, Op{Type: OpTypeCreate, Collection: posts, Rkey: strPtr(fmt.Sprintf("k%02d", i)), Record: rmPostRecord(fmt.Sprint(i % 7))})
	}
	mustApply(t, s, did, ops...)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	written, failed := 0, 0
	for i := range 60 {
		// Each round lacks another node and writes at another place.
		nodes, _, _ := storedLinks(t, s, did)
		sorted := slices.SortedFunc(maps.Keys(nodes), func(a, b cbor.CID) int { return strings.Compare(a.String(), b.String()) })
		var lost models.Block
		c := sorted[i%len(sorted)]
		if err := s.db.Client().First(&lost, "did = ? AND cid = ?", did, c.Bytes()).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Client().Exec("DELETE FROM blocks WHERE did = ? AND cid = ?", did, c.Bytes()).Error; err != nil {
			t.Fatal(err)
		}
		op := Op{Type: OpTypeDelete, Collection: posts, Rkey: strPtr(fmt.Sprintf("k%02d", i))}
		if i%3 == 0 {
			op.Type, op.Record = OpTypeUpdate, rmPostRecord(fmt.Sprint(i%5))
		}
		before := importState(t, s, did)
		logs.Reset()
		_, err := s.repoman.applyWrites(t.Context(), mustRepoActor(t, s, did).Repo, []Op{op}, nil, nil)
		switch {
		case err == nil:
			written++
		case !errors.Is(err, mst.ErrBlockNotFound):
			t.Fatal(err)
		default:
			failed++
			if !reflect.DeepEqual(before, importState(t, s, did)) {
				t.Error("a write that failed changed the repo")
			}
			if line := logs.String(); !strings.Contains(line, "level=ERROR") || !strings.Contains(line, did) || !strings.Contains(line, c.String()) {
				t.Errorf("no log of the missing block %s of %s: %q", c, did, line)
			} else if strings.Contains(line, "reads all of it") {
				t.Errorf("the whole tree was read, which can't bring back a block: %q", line)
			}
		}
		// With the node back, nothing else may be missing or left over.
		if err := s.db.Client().Create(&lost).Error; err != nil {
			t.Fatal(err)
		}
		if _, _, links := storedLinks(t, s, did); err == nil && links[c] == 0 {
			t.Errorf("a write without the node %s replaced it", c)
		}
		checkLinks(t, s, did)
		if t.Failed() {
			t.Fatalf("in round %d", i)
		}
	}
	if written < 10 || failed < 10 {
		t.Errorf("%d writes went through and %d failed; that tests one side only", written, failed)
	}
	t.Logf("%d writes went through, %d failed", written, failed)
}

// A repo whose rev was checked, but that was changed past cocoon: a write that
// meets the damage reads the whole tree and puts it right.
func TestDamageInACheckedRepo(t *testing.T) {
	t.Run("tree", func(t *testing.T) {
		s, acct := newRepairServer(t)
		untrimmedFixture(t, s, acct, 1, 3)
		if err := s.db.Client().Exec("UPDATE repos SET checked_rev = rev WHERE did = ?", acct.Did).Error; err != nil {
			t.Fatal(err)
		}
		mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("new"), Record: rmPostRecord("new")})
		if check, _ := headCheck(t, s, acct.Did); check.NeedsRepair() {
			t.Errorf("not repaired: %v", check.Problems())
		}
		// The repair leaves the old nodes for gc-repos.
		_, _, links := storedLinks(t, s, acct.Did)
		if repo, rows := getRepo(t, s, acct.Did), repeatedRows(t, s, acct.Did); repo.CheckedRev != repo.Rev || !maps.Equal(rows, repeatedLinks(links)) {
			t.Errorf("rev %s was checked at %q with the counts %v, want %v", repo.Rev, repo.CheckedRev, rows, repeatedLinks(links))
		}
	})
	t.Run("counts", func(t *testing.T) {
		s, did := newApplyWritesServer(t)
		op := func(typ OpType, key string) Op {
			o := Op{Type: typ, Collection: "app.bsky.feed.post", Rkey: &key}
			if typ == OpTypeCreate {
				o.Record = rmPostRecord("same")
			}
			return o
		}
		mustApply(t, s, did, op(OpTypeCreate, "a"), op(OpTypeCreate, "b"), op(OpTypeCreate, "c"), op(OpTypeCreate, "d"))
		if err := s.db.Client().Exec("DELETE FROM repeated_records").Error; err != nil {
			t.Fatal(err)
		}
		mustApply(t, s, did, op(OpTypeDelete, "a"), op(OpTypeDelete, "b"))
		checkLinks(t, s, did)
	})
}

// The column allows a block without a rev. One more link to it counts all the same:
// with a count too low, deleting one link would take the block from the other.
func TestStoredBlockWithoutARev(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		s.evtman = s.newTestEvtman(t)
		s.repoman = NewRepoMan(s)
		acct := s.createTestAccount(t, "alice.pds.test")
		s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
		op := func(typ OpType, key string) Op {
			o := Op{Type: typ, Collection: "app.bsky.feed.post", Rkey: &key}
			if typ == OpTypeCreate {
				o.Record = rmPostRecord("same")
			}
			return o
		}
		mustApply(t, s, acct.Did, op(OpTypeCreate, "a"))
		if err := s.db.Client().Exec("UPDATE blocks SET rev = NULL WHERE did = ?", acct.Did).Error; err != nil {
			t.Fatal(err)
		}
		mustApply(t, s, acct.Did, op(OpTypeCreate, "b"))
		mustApply(t, s, acct.Did, op(OpTypeDelete, "a"))
		checkLinks(t, s, acct.Did)
	})
}

// If the database says that some blocks were stored already, but none of them turns
// up, the links can't be counted.
func TestStoreBlocksRefusesToMiscount(t *testing.T) {
	b := []byte("block")
	c := repoChange{did: "did:plc:a", rev: "2", blocks: []carutil.Block{{CID: cbor.ComputeCID(cbor.CodecRaw, b), Data: b}}}
	err := c.storeBlocks(func(string, ...any) (int64, error) { return 0, nil })
	if err == nil {
		t.Error("stored a commit with a block that is neither new nor stored")
	}
}

// SQLite looks blocks and counts up by CID, also when its statistics say that an
// account has so few blocks that the index on (did, rev) would do.
func TestRepoWritePlans(t *testing.T) {
	s, did := newApplyWritesServer(t)
	gdb := s.db.Client()
	var small []models.Block
	var counts []models.RepeatedRecord
	for i := range 1000 {
		b := []byte(fmt.Sprint(i))
		c := cbor.ComputeCID(cbor.CodecDagCBOR, b).Bytes()
		small = append(small, models.Block{Did: fmt.Sprintf("did:plc:small%d", i/2), Cid: c, Rev: fmt.Sprint(i), Value: b})
		counts = append(counts, models.RepeatedRecord{Did: fmt.Sprintf("did:plc:small%d", i/2), Cid: c, Links: 2})
	}
	if err := errors.Join(gdb.CreateInBatches(small, 100).Error, gdb.CreateInBatches(counts, 100).Error, gdb.Exec("ANALYZE").Error); err != nil {
		t.Fatal(err)
	}
	type stmt struct {
		sql  string
		args []any
	}
	seen := map[string]stmt{}
	countStatements(t, s, func(sql string, args int) int {
		if !strings.HasPrefix(sql, "INSERT") && (strings.Contains(sql, "blocks") || strings.Contains(sql, "repeated_records")) {
			seen[sql] = stmt{sql, make([]any, args)}
		}
		return 0
	})
	op := func(typ OpType, i int, text string) Op {
		key := fmt.Sprintf("%04d", i)
		o := Op{Type: typ, Collection: "app.bsky.feed.post", Rkey: &key}
		if typ != OpTypeDelete {
			o.Record = rmPostRecord(text)
		}
		return o
	}
	for batch := range 10 {
		var ops []Op
		for i := range 100 {
			ops = append(ops, op(OpTypeCreate, batch*100+i, fmt.Sprint(i/2)))
		}
		mustApply(t, s, did, ops...)
	}
	mustApply(t, s, did, op(OpTypeCreate, 2000, "new"))
	mustApply(t, s, did, op(OpTypeCreate, 2001, "new"), op(OpTypeCreate, 2002, "new too"), op(OpTypeCreate, 2003, "new too"))
	mustApply(t, s, did, op(OpTypeUpdate, 2000, "newer"))
	mustApply(t, s, did, op(OpTypeDelete, 2001, ""))
	mustApply(t, s, did, op(OpTypeDelete, 500, ""))
	checkLinks(t, s, did)
	kinds := map[string]bool{}
	for _, q := range maps.Clone(seen) { // EXPLAIN is seen too
		verb, _, _ := strings.Cut(q.sql, " ")
		kinds[verb] = true
		var plan []struct{ Detail string }
		if err := gdb.Raw("EXPLAIN QUERY PLAN "+q.sql, q.args...).Scan(&plan).Error; err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
		for _, step := range plan {
			// An account has one row of repos and of recent_blocks.
			one := strings.Contains(step.Detail, "autoindex_repos_1") || strings.Contains(step.Detail, "autoindex_recent_blocks_1")
			scans := strings.HasPrefix(step.Detail, "SCAN ") || strings.HasSuffix(step.Detail, "(did=?)") && !one
			if scans && q.sql != "DELETE FROM repeated_records WHERE did = ?" {
				t.Errorf("%.150s: %s", q.sql, step.Detail)
			}
		}
	}
	if !kinds["SELECT"] || !kinds["UPDATE"] || !kinds["DELETE"] || len(seen) < 8 {
		t.Errorf("only %d statements of the kinds %v", len(seen), kinds)
	}
}

// gc-repos also puts right a count that a block without a link made too high.
func TestRepoGcCountsAnew(t *testing.T) {
	s, did := newApplyWritesServer(t)
	op := func(typ OpType, key, text string) Op {
		o := Op{Type: typ, Collection: "app.bsky.feed.post", Rkey: &key}
		if typ != OpTypeDelete {
			o.Record = rmPostRecord(text)
		}
		return o
	}
	mustApply(t, s, did, op(OpTypeCreate, "one", "x"))
	var kept []models.Block
	if err := s.db.Client().Find(&kept, "did = ?", did).Error; err != nil {
		t.Fatal(err)
	}
	mustApply(t, s, did, op(OpTypeUpdate, "one", "y"))
	// As an older version's repair left them.
	if err := s.db.Client().Clauses(clause.OnConflict{DoNothing: true}).Create(&kept).Error; err != nil {
		t.Fatal(err)
	}
	mustApply(t, s, did, op(OpTypeCreate, "two", "x"))
	if rows := repeatedRows(t, s, did); len(rows) != 1 {
		t.Fatalf("repeated_records has %v, want one count that is too high", rows)
	}
	if res, err := RunRepoGcMigration(t.Context(), s.db.Client(), RepoGcOptions{Dids: []string{did}, Logger: s.logger}); err != nil || res[0].Err != nil || res[0].RemovedBlocks == 0 {
		t.Fatalf("%+v, %v", res, err)
	}
	mustApply(t, s, did, op(OpTypeDelete, "two", ""))
	checkLinks(t, s, did)
}
