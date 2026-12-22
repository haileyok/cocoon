package server

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/backlinks"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
	"gorm.io/gorm"
)

// linkRecord is a valid record of one of the four collections, or another
// with the same shape.
func linkRecord(collection, subject string, n int) MarshalableMap {
	rec := MarshalableMap{"$type": collection, "createdAt": fmt.Sprintf("2026-01-01T00:00:%02dZ", n)}
	if strings.HasPrefix(subject, "at://") {
		rec["subject"] = map[string]any{"uri": subject, "cid": "bafyreib2ekdbxphlgskkbpgagdgnlyf7f2bz4fnjslttpuo3tta5ijjsle"}
	} else {
		rec["subject"] = subject
	}
	return rec
}

// tid is a record key that likes and the rest can have, one for each letter.
func tid(letter string) string { return "3k2yihcrlxs2" + letter }

func storedKeys(t *testing.T, s *Server, did string) []string {
	t.Helper()
	var keys []string
	for _, r := range storedRecords(t, s, did) {
		keys = append(keys, r.Nsid[strings.LastIndex(r.Nsid, ".")+1:]+"/"+r.Rkey)
	}
	return keys
}

const (
	postA = "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k2yihcrlxs2c"
	postB = "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k2yihcrlxs2d"
	userA = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	userB = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
)

// createRecord keeps one like, repost, follow or block of a subject: it
// deletes the others in the same commit.
func TestCreateRecordReplacesSameSubject(t *testing.T) {
	for collection, subjects := range map[string][2]string{
		"app.bsky.feed.like":    {postA, postB},
		"app.bsky.feed.repost":  {postA, postB},
		"app.bsky.graph.follow": {userA, userB},
		"app.bsky.graph.block":  {userA, userB},
	} {
		t.Run(collection, func(t *testing.T) {
			s := newRecordWriteServer(t)
			name := collection[strings.LastIndex(collection, ".")+1:]
			n := 0
			create := func(key, subject, extra string) map[string]any {
				t.Helper()
				rkey := tid(key)
				n++
				code, out := s.post(t, "createRecord", `{"repo":"$DID","collection":"`+collection+`","rkey":"`+rkey+`","record":`+string(recordJSON(t, linkRecord(collection, subject, n)))+extra+`}`)
				if code != 200 {
					t.Fatalf("create %s: %d %v", rkey, code, out)
				}
				if uri := "at://" + s.acct.Did + "/" + collection + "/" + rkey; out["uri"] != uri || out["cid"] == nil || out["commit"] == nil {
					t.Fatalf("create %s answered %v", rkey, out)
				}
				return out
			}
			want := func(rkeys ...string) {
				t.Helper()
				for i := range rkeys {
					rkeys[i] = name + "/" + tid(rkeys[i])
				}
				if got := storedKeys(t, s.Server, s.acct.Did); !slices.Equal(got, rkeys) {
					t.Fatalf("records %v, want %v", got, rkeys)
				}
				if got := len(walkMstLeaves(t, s.Server, s.acct.Did)); got != len(rkeys) {
					t.Fatalf("%d records in the tree, want %d", got, len(rkeys))
				}
			}
			create("a", subjects[0], "")
			create("b", subjects[1], "")
			create("c", subjects[0], "")
			want("b", "c")
			// The caller can turn it off along with validation.
			create("d", subjects[0], `,"validate":false`)
			want("b", "c", "d")
			create("e", subjects[0], `,"validate":true`)
			want("b", "e")
			// At the key of the one it replaces.
			create("e", subjects[0], "")
			want("b", "e")
			// Another key cannot be overwritten.
			code, out := s.post(t, "createRecord", `{"repo":"$DID","collection":"`+collection+`","rkey":"`+tid("b")+`","record":`+string(recordJSON(t, linkRecord(collection, subjects[0], 50)))+`}`)
			if code != 400 {
				t.Fatalf("create over another subject's record: %d %v", code, out)
			}
			want("b", "e")
			// Only createRecord replaces.
			for method, body := range map[string]string{
				"putRecord":   `{"repo":"$DID","collection":"` + collection + `","rkey":"` + tid("f") + `","record":` + string(recordJSON(t, linkRecord(collection, subjects[0], 51))) + `}`,
				"applyWrites": `{"repo":"$DID","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"` + collection + `","rkey":"` + tid("g") + `","value":` + string(recordJSON(t, linkRecord(collection, subjects[0], 52))) + `}]}`,
			} {
				if code, out := s.post(t, method, body); code != 200 {
					t.Fatalf("%s: %d %v", method, code, out)
				}
			}
			want("b", "e", "f", "g")
			// Changing a record's subject moves it.
			if code, out := s.post(t, "putRecord", `{"repo":"$DID","collection":"`+collection+`","rkey":"`+tid("f")+`","record":`+string(recordJSON(t, linkRecord(collection, subjects[1], 53)))+`}`); code != 200 {
				t.Fatalf("put: %d %v", code, out)
			}
			create("h", subjects[0], "")
			want("b", "f", "h")
			create("i", subjects[1], "")
			want("h", "i")
		})
	}
}

// The same subject in another collection, in a collection that is not one of
// the four, or in another account, is no duplicate.
func TestSameSubjectScope(t *testing.T) {
	s := newRecordWriteServer(t)
	other := s.createTestAccount(t, "other.pds.test")
	s.seedGenesisRepo(t, other.Did, other.SigningKey)
	like := linkRecord("app.bsky.feed.like", postA, 1)
	mustApply(t, s.Server, other.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.like", Rkey: strPtr("x"), Record: &like})
	for i, collection := range []string{"app.bsky.feed.like", "app.bsky.feed.repost", "com.example.like", "com.example.like"} {
		body := fmt.Sprintf(`{"repo":"$DID","collection":%q,"rkey":%q,"record":%s}`, collection, tid(string(rune('a'+i))), recordJSON(t, linkRecord(collection, postA, i)))
		if code, out := s.post(t, "createRecord", body); code != 200 {
			t.Fatalf("%s: %d %v", collection, code, out)
		}
	}
	if got := storedKeys(t, s.Server, s.acct.Did); len(got) != 4 {
		t.Errorf("the account has %v", got)
	}
	if got := storedKeys(t, s.Server, other.Did); len(got) != 1 {
		t.Errorf("the other account has %v", got)
	}
}

// The delete of a duplicate is part of creating its replacement, so it needs
// no permission of its own.
func TestReplaceSameSubjectNeedsCreateOnly(t *testing.T) {
	s := newRecordWriteServer(t)
	body := func(rkey string) string {
		return `{"repo":"` + s.acct.Did + `","collection":"app.bsky.feed.like","rkey":"` + rkey + `","record":` + string(recordJSON(t, linkRecord("app.bsky.feed.like", postA, 1))) + `}`
	}
	if code, out := s.post(t, "createRecord", body(tid("a"))); code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	r := httptest.NewRequest("POST", "/xrpc/com.atproto.repo.createRecord", strings.NewReader(body(tid("b"))))
	r.Header.Set("Content-Type", "application/json")
	setProxyTestOAuth(t, s.Server, r, s.acct.Did, "atproto repo:app.bsky.feed.like?action=create")
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	if got := storedKeys(t, s.Server, s.acct.Did); w.Code != http.StatusOK || !slices.Equal(got, []string{"like/" + tid("b")}) {
		t.Fatalf("%d %s, records %v", w.Code, w.Body, got)
	}
}

// The commit is one a relay accepts, with the delete and the create in it.
func TestReplaceSameSubjectEvent(t *testing.T) {
	s := newSubscribeTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	var ops []Op
	for i := range 205 {
		rkey := fmt.Sprintf("k%03d", i)
		rec := linkRecord("app.bsky.feed.like", postA, i%60)
		ops = append(ops, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.like", Rkey: &rkey, Record: &rec})
	}
	mustApply(t, s, acct.Did, ops[:150]...)
	mustApply(t, s, acct.Did, ops[150:]...)
	prepared, err := prepareRecordMap(linkRecord("app.bsky.feed.like", postA, 1))
	if err != nil {
		t.Fatal(err)
	}
	create := func(rkey string) Op {
		return Op{Type: OpTypeCreate, Collection: "app.bsky.feed.like", Rkey: &rkey, prepared: prepared, onePerSubject: true}
	}
	// A commit holds 200 ops, so this many take two creates.
	evt, _ := applyCapture(t, s, acct, create("new1"))
	if len(evt.Ops) != 200 || evt.Ops[0].Action != "delete" || evt.Ops[199].Action != "create" || evt.Ops[199].Path != "app.bsky.feed.like/new1" {
		t.Fatalf("%d ops, first %+v", len(evt.Ops), evt.Ops[0])
	}
	if evt, _ = applyCapture(t, s, acct, create("new2")); len(evt.Ops) != 8 {
		t.Fatalf("%d ops, want 8", len(evt.Ops))
	}
	if got := storedKeys(t, s, acct.Did); !slices.Equal(got, []string{"like/new2"}) {
		t.Fatalf("records left: %v", got)
	}
}

// An imported repository is indexed like one written here.
func TestImportIndexesSubjects(t *testing.T) {
	s := newRecordWriteServer(t)
	root, blocks, _ := importFixture(t, s.acct.Did, []string{"app.bsky.feed.like/old"}, linkRecord("app.bsky.feed.like", postA, 1))
	if code, msg := callImportRepo(t, s.Server, s.acct, bytes.NewReader(importCAR(t, []cid.Cid{root}, blocks))); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}
	if code, out := s.post(t, "createRecord", `{"repo":"$DID","collection":"app.bsky.feed.like","rkey":"`+tid("a")+`","record":`+string(recordJSON(t, linkRecord("app.bsky.feed.like", postA, 2)))+`}`); code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	if got := storedKeys(t, s.Server, s.acct.Did); !slices.Equal(got, []string{"like/" + tid("a")}) {
		t.Fatalf("records left: %v", got)
	}
}

// backlinkDatabases runs f on an empty SQLite database and, if one is
// configured, on PostgreSQL. f makes the tables.
func backlinkDatabases(t *testing.T, f func(t *testing.T, gdb *gorm.DB)) {
	t.Run("sqlite", func(t *testing.T) {
		s := newTestServer(t)
		gdb := s.db.Client()
		if err := gdb.Exec("DROP TABLE records").Error; err != nil {
			t.Fatal(err)
		}
		f(t, gdb)
	})
	t.Run("postgres", func(t *testing.T) { f(t, postgresTestDB(t)) })
}

// A database from a version without the column gets it, its indexes and its
// values at the next start, and again after that version has run on it.
func TestMigrateBacklinks(t *testing.T) {
	backlinkDatabases(t, func(t *testing.T, gdb *gorm.DB) {
		blob := "blob"
		if gdb.Name() == "postgres" {
			blob = "bytea"
		}
		if err := gdb.Exec("CREATE TABLE records (did text, created_at text, nsid text, rkey text, cid text, value " + blob + ", PRIMARY KEY (did, nsid, rkey))").Error; err != nil {
			t.Fatal(err)
		}
		encode := func(rec MarshalableMap) []byte {
			p, err := prepareRecordMap(rec)
			if err != nil {
				t.Fatal(err)
			}
			return p.cbor
		}
		insert := func(nsid, rkey string, value []byte) {
			t.Helper()
			if err := gdb.Exec("INSERT INTO records (did, created_at, nsid, rkey, cid, value) VALUES (?, ?, ?, ?, ?, ?)", userA, "x", nsid, rkey, "x", value).Error; err != nil {
				t.Fatal(err)
			}
		}
		migrate := func() {
			t.Helper()
			if err := gdb.AutoMigrate(&models.Record{}); err != nil {
				t.Fatal(err)
			}
			if err := migrateBacklinks(gdb, slog.Default()); err != nil {
				t.Fatal(err)
			}
		}
		for i := range 1100 { // more than two batches
			insert("app.bsky.feed.like", fmt.Sprintf("k%04d", i), encode(linkRecord("app.bsky.feed.like", fmt.Sprintf("%s%d", postA, i%1000), i%60)))
		}
		insert("app.bsky.graph.follow", "f", encode(linkRecord("app.bsky.graph.follow", userB, 1)))
		insert("app.bsky.graph.follow", "broken", []byte{0xff})
		insert("app.bsky.graph.block", "nosubject", encode(MarshalableMap{"$type": "app.bsky.graph.block"}))
		insert("app.bsky.feed.post", "p", encode(postRecord("x")))

		check := func(wantPosts int64) {
			t.Helper()
			var rows []models.Record
			if err := gdb.Order("nsid, rkey").Find(&rows).Error; err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				want := &models.Record{Did: row.Did, Nsid: row.Nsid, Value: row.Value}
				_ = want.BeforeCreate(nil)
				if (row.Backlink == nil) != (want.Backlink == nil) || row.Backlink != nil && *row.Backlink != *want.Backlink {
					t.Fatalf("%s/%s: backlink %v, want %v", row.Nsid, row.Rkey, row.Backlink, want.Backlink)
				}
			}
			var without int64
			if err := gdb.Model(&models.Record{}).Where("backlink IS NULL").Count(&without).Error; err != nil || without != wantPosts {
				t.Fatalf("%d rows without a backlink, %v; want only the %d posts", without, err, wantPosts)
			}
			s := &Server{db: db.NewDB(gdb)}
			prepared, err := prepareRecordMap(linkRecord("app.bsky.feed.like", postA+"7", 59))
			if err != nil {
				t.Fatal(err)
			}
			dups, err := sameSubject(context.Background(), s.db, userA, Op{Collection: "app.bsky.feed.like", prepared: prepared})
			if err != nil || len(dups) != 2 {
				t.Fatalf("duplicates of %s7: %v, %v", postA, dups, err)
			}
		}
		migrate()
		check(1)
		migrate()
		check(1)
		// The older version comes back for a while.
		insert("app.bsky.feed.repost", "r", encode(linkRecord("app.bsky.feed.repost", postB, 1)))
		insert("app.bsky.feed.post", "p2", encode(postRecord("y")))
		migrate()
		check(2)

		// A write by that version can leave a stale key behind. It finds the
		// record, whose subject is then compared.
		if err := gdb.Exec("UPDATE records SET value = ? WHERE rkey = 'k0007'", encode(linkRecord("app.bsky.feed.like", postB, 1))).Error; err != nil {
			t.Fatal(err)
		}
		prepared, _ := prepareRecordMap(linkRecord("app.bsky.feed.like", postA+"7", 59))
		dups, err := sameSubject(context.Background(), db.NewDB(gdb), userA, Op{Collection: "app.bsky.feed.like", prepared: prepared})
		if err != nil || len(dups) != 1 || *dups[0].Rkey != "k1007" {
			t.Fatalf("with a stale key: %v, %v", dups, err)
		}
	})
}

// Half of a key comes from the account, so an account made for it can have rows
// under another's keys. However many there are, and wherever they are in the
// index, they hide none of the account's own duplicates.
func TestSameSubjectBehindForeignRows(t *testing.T) {
	backlinkDatabases(t, func(t *testing.T, gdb *gorm.DB) {
		if err := gdb.AutoMigrate(&models.Record{}); err != nil {
			t.Fatal(err)
		}
		if err := migrateBacklinks(gdb, slog.Default()); err != nil {
			t.Fatal(err)
		}
		prepared, err := prepareRecordMap(linkRecord("app.bsky.feed.like", postA, 1))
		if err != nil {
			t.Fatal(err)
		}
		insert := func(did, nsid, rkey string) {
			t.Helper()
			rec := models.Record{Did: did, Nsid: nsid, Rkey: rkey, Value: prepared.cbor}
			if err := gdb.Create(&rec).Error; err != nil {
				t.Fatal(err)
			}
			if err := gdb.Exec("UPDATE records SET backlink = ? WHERE did = ? AND nsid = ? AND rkey = ?",
				*backlinks.Key(userA, "app.bsky.feed.like", prepared.cbor), did, nsid, rkey).Error; err != nil {
				t.Fatal(err)
			}
		}
		for i := range maxWrites {
			insert(userB, "app.bsky.feed.like", fmt.Sprintf("before%d", i))
			insert(userA, "app.bsky.feed.repost", fmt.Sprintf("before%d", i))
		}
		insert(userA, "app.bsky.feed.like", "own")
		for i := range maxWrites {
			insert(userB, "app.bsky.feed.like", fmt.Sprintf("later%d", i))
		}
		dups, err := sameSubject(context.Background(), db.NewDB(gdb), userA, Op{Collection: "app.bsky.feed.like", prepared: prepared})
		if err != nil || len(dups) != 1 || *dups[0].Rkey != "own" {
			t.Fatalf("duplicates %v, %v; want the account's own", dups, err)
		}
	})
}

// Records too large to read at once don't keep the account from its next like.
func TestSameSubjectAmongLargeRecords(t *testing.T) {
	s := newTestServer(t)
	prepared, err := prepareRecordMap(linkRecord("app.bsky.feed.like", postA, 1))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Create(t.Context(), &models.Record{Did: userA, Nsid: "app.bsky.feed.like", Rkey: "own", Value: prepared.cbor}, nil).Error; err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, "INSERT INTO records (did, nsid, rkey, value, backlink) SELECT did, nsid, 'large' || n.value, zeroblob(50000000), backlink FROM records, json_each('[1,2,3]') n")
	dups, err := sameSubject(t.Context(), s.db, userA, Op{Collection: "app.bsky.feed.like", prepared: prepared})
	if err != nil || len(dups) != 1 || *dups[0].Rkey != "own" {
		t.Fatalf("duplicates %v, %v; want the account's own", dups, err)
	}
}

// Neither query may read an account's likes one by one.
func TestBacklinkQueryPlans(t *testing.T) {
	backlinkDatabases(t, func(t *testing.T, gdb *gorm.DB) {
		if err := gdb.AutoMigrate(&models.Record{}); err != nil {
			t.Fatal(err)
		}
		if err := migrateBacklinks(gdb, slog.Default()); err != nil {
			t.Fatal(err)
		}
		explain := "EXPLAIN QUERY PLAN "
		fill := `WITH RECURSIVE g(g) AS (SELECT 1 UNION ALL SELECT g + 1 FROM g WHERE g < 20000)
			INSERT INTO records (did, nsid, rkey, value, backlink) SELECT 'did:plc:x', 'app.bsky.feed.like', 'k' || g, 'x', g FROM g`
		if gdb.Name() == "postgres" {
			explain = "EXPLAIN "
			fill = strings.ReplaceAll(fill, "'x', g", "'x'::bytea, g")
		}
		if err := gdb.Exec(fill).Error; err != nil {
			t.Fatal(err)
		}
		for _, analyzed := range []bool{false, true} {
			if analyzed {
				if err := gdb.Exec("ANALYZE").Error; err != nil {
					t.Fatal(err)
				}
			}
			for query, index := range map[string]string{
				strings.NewReplacer("backlink = ?", "backlink = 5", "LIMIT ?", "LIMIT 199", "?", "'did:plc:x'").Replace(sameSubjectQuery.SQL()): "idx_records_backlink",
				"SELECT did, nsid, rkey, value FROM records WHERE " + withoutBacklink + " LIMIT 500":                                            "idx_records_without_backlink",
			} {
				rows, err := gdb.Raw(explain + query).Rows()
				if err != nil {
					t.Fatal(err)
				}
				var plan []string
				for rows.Next() {
					cols, _ := rows.Columns()
					vals := make([]any, len(cols))
					for i := range vals {
						vals[i] = new(any)
					}
					if err := rows.Scan(vals...); err != nil {
						t.Fatal(err)
					}
					plan = append(plan, fmt.Sprint(*vals[len(vals)-1].(*any)))
				}
				rows.Close()
				got := strings.Join(plan, "\n")
				t.Logf("analyzed %v: %s\n%s", analyzed, query, got)
				if !strings.Contains(got, index) {
					t.Errorf("analyzed %v: %s does not use %s:\n%s", analyzed, query, index, got)
				}
			}
		}
	})
}
