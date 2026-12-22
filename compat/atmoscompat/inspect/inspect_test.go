package inspect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/haileyok/cocoon/models"
)

func cidOf(codec uint64, b []byte) cid.Cid {
	c, err := cid.NewPrefixV1(codec, multihash.SHA2_256).Sum(b)
	if err != nil {
		panic(err)
	}
	return c
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustCBOR(t *testing.T, json string) []byte {
	t.Helper()
	m, err := atdata.UnmarshalJSON([]byte(json))
	if err != nil {
		t.Fatal(err)
	}
	b, err := atdata.MarshalCBOR(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func commitBytes(t *testing.T, ev *comatproto.SyncSubscribeRepos_Commit) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := ev.MarshalCBOR(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func fileHash(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fixture builds a cocoon SQLite database with the production models and one
// known row per category, and returns its path.
func fixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cocoon.db")
	gdb, err := gorm.Open(sqlite.Open(path), &gorm.Config{Logger: gormlogger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.AutoMigrate(&models.Repo{}, &models.Block{}, &models.Record{}, &models.PublicBlobRef{},
		&models.Blob{}, &models.EventRecord{}, &models.SpaceRecord{}, &models.SpaceRecordBlob{}, &models.SpaceRecordOplog{}); err != nil {
		t.Fatal(err)
	}
	create := func(v any) {
		t.Helper()
		if err := gdb.Create(v).Error; err != nil {
			t.Fatal(err)
		}
	}
	did := "did:plc:abc"

	good := mustCBOR(t, `{"$type":"app.bsky.feed.post","text":"hi","createdAt":"2026-12-14T00:00:00.000Z"}`)
	goodCID := cidOf(cid.DagCBOR, good)
	// {"$type":"x","f":1.5} as float32, which strict DAG-CBOR forbids.
	float := mustHex("a2" + "6166" + "fa3fc00000" + "6524747970656178")
	// {"$type":"x","f":1.5} as float64: atmos decodes it, indigo atdata does not
	// (cocoon reads it through the go-ipld-cbor fallback).
	float64Frac := mustHex("a2" + "6166" + "fb3ff8000000000000" + "6524747970656178")
	// {"$type":"x","f":2.0} as float64: atdata normalises it to the integer 2,
	// atmos decodes a float that its JSON encoder then refuses.
	float64Int := mustHex("a2" + "6166" + "fb4000000000000000" + "6524747970656178")
	// Same keys, unsorted ("$type" before "f") and an integer value.
	unsorted := mustHex("a2" + "6524747970656178" + "6166" + "01")
	legacy := mustCBOR(t, `{"$type":"x.y.z","text":"a"}`)
	// atdata would rewrite a legacy blob from JSON, so build the CBOR map by hand:
	// {"$type":"x","img":{"cid":"<cid>","mimeType":"image/png"}}
	blobCID := cidOf(cid.Raw, []byte("img")).String()
	legacy = buildLegacyBlobRecord(t, blobCID)
	cidv0 := mustHex("1220" + strings.Repeat("ab", 32))
	blake3 := mustHex("01711e20" + strings.Repeat("cd", 32))
	big := bytes.Repeat([]byte{7}, 1<<20+1)
	// atmos limits a CAR section (36-byte CID plus data) to 1 MiB.
	atLimit := bytes.Repeat([]byte{8}, 1<<20-36)
	overLimit := bytes.Repeat([]byte{9}, 1<<20-35)
	// {"$type":"x","f":tag 0 + 1}: no decoder accepts CBOR tag 0.
	tagged := mustHex("a2" + "6166" + "c001" + "6524747970656178")

	// blocks: good, float (strict reject), CIDv0, blake3, oversize raw, hash mismatch.
	create(&models.Block{Did: did, Cid: goodCID.Bytes(), Rev: "r", Value: good})
	create(&models.Block{Did: did, Cid: cidOf(cid.DagCBOR, float).Bytes(), Rev: "r", Value: float})
	create(&models.Block{Did: did, Cid: cidv0, Rev: "r", Value: []byte{1}})
	create(&models.Block{Did: did, Cid: blake3, Rev: "r", Value: []byte{2}})
	create(&models.Block{Did: did, Cid: cidOf(cid.Raw, big).Bytes(), Rev: "r", Value: big})
	create(&models.Block{Did: did, Cid: cidOf(cid.Raw, atLimit).Bytes(), Rev: "r", Value: atLimit})
	create(&models.Block{Did: did, Cid: cidOf(cid.Raw, overLimit).Bytes(), Rev: "r", Value: overLimit})
	create(&models.Block{Did: did, Cid: cidOf(cid.Raw, []byte("x")).Bytes(), Rev: "r", Value: []byte("y")})

	// repos: good root, no root yet, CIDv0 root.
	create(&models.Repo{Did: did, Email: "a@x", Root: goodCID.Bytes()})
	create(&models.Repo{Did: "did:plc:new", Email: "b@x"})
	create(&models.Repo{Did: "did:plc:old", Email: "c@x", Root: cidv0})

	// records: good, float, unsorted keys, legacy blob, CIDv0 string in cid column.
	create(&models.Record{Did: did, Nsid: "app.bsky.feed.post", Rkey: "good", Cid: goodCID.String(), Value: good})
	create(&models.Record{Did: did, Nsid: "x", Rkey: "float", Cid: cidOf(cid.DagCBOR, float).String(), Value: float})
	create(&models.Record{Did: did, Nsid: "x", Rkey: "unsorted", Cid: cidOf(cid.DagCBOR, unsorted).String(), Value: unsorted})
	create(&models.Record{Did: did, Nsid: "x", Rkey: "float64frac", Cid: cidOf(cid.DagCBOR, float64Frac).String(), Value: float64Frac})
	create(&models.Record{Did: did, Nsid: "x", Rkey: "float64int", Cid: cidOf(cid.DagCBOR, float64Int).String(), Value: float64Int})
	create(&models.Record{Did: did, Nsid: "x", Rkey: "legacy", Cid: cidOf(cid.DagCBOR, legacy).String(), Value: legacy})
	create(&models.Record{Did: did, Nsid: "x", Rkey: "tagged", Cid: cidOf(cid.DagCBOR, tagged).String(), Value: tagged})
	create(&models.Record{Did: did, Nsid: "x", Rkey: "v0", Cid: "Qm" + strings.Repeat("a", 44), Value: good})

	create(&models.PublicBlobRef{Did: did, Nsid: "x", Rkey: "a", BlobCid: blobCID})
	create(&models.Blob{Did: did, Cid: cidOf(cid.Raw, []byte("img")).Bytes(), CreatedAt: "t"})
	create(&models.SpaceRecord{Uri: "ats://x/1", Did: did, Space: "s", Collection: "c", Rkey: "1",
		Cid: goodCID.String(), Value: good, RepoRev: "r", IndexedAt: "t"})
	// Space records are read with atdata alone, so a float64 one is unreadable.
	create(&models.SpaceRecord{Uri: "ats://x/2", Did: did, Space: "s", Collection: "c", Rkey: "2",
		Cid: cidOf(cid.DagCBOR, float64Frac).String(), Value: float64Frac, RepoRev: "r", IndexedAt: "t"})
	oplogCID := goodCID.String()
	create(&models.SpaceRecordOplog{Did: did, Space: "s", Rev: "r", Idx: 0, Action: "create", Uri: "u",
		Collection: "c", Rkey: "1", Cid: &oplogCID})

	// events: commit with blobs, commit with empty blocks, identity, garbage commit.
	c1 := lexutil.LexLink(goodCID)
	withBlobs := commitBytes(t, &comatproto.SyncSubscribeRepos_Commit{Repo: did, Rev: "3l3qo2vutsw2b", Seq: 1,
		Time: "t", Commit: c1, Blocks: []byte{1}, Blobs: []lexutil.LexLink{c1}, Ops: []*comatproto.SyncSubscribeRepos_RepoOp{}})
	emptyBlocks := commitBytes(t, &comatproto.SyncSubscribeRepos_Commit{Repo: did, Rev: "3l3qo2vutsw2b", Seq: 2,
		Time: "t", Commit: c1, Blobs: []lexutil.LexLink{}, Ops: []*comatproto.SyncSubscribeRepos_RepoOp{}})
	handle := "a.test"
	var idBuf bytes.Buffer
	if err := (&comatproto.SyncSubscribeRepos_Identity{Did: did, Seq: 3, Time: "t", Handle: &handle}).MarshalCBOR(&idBuf); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	create(&models.EventRecord{Seq: 1, CreatedAt: now, Did: did, Type: "commit", Data: withBlobs})
	create(&models.EventRecord{Seq: 2, CreatedAt: now, Did: did, Type: "commit", Data: emptyBlocks})
	create(&models.EventRecord{Seq: 3, CreatedAt: now, Did: did, Type: "identity", Data: idBuf.Bytes()})
	create(&models.EventRecord{Seq: 4, CreatedAt: now, Did: did, Type: "commit", Data: []byte{0xff}})
	// A NULL type must be reported, not abort the run.
	if err := gdb.Exec("INSERT INTO event_records (seq, created_at, did, type, data) VALUES (5, ?, NULL, NULL, x'00')", now).Error; err != nil {
		t.Fatal(err)
	}

	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func buildLegacyBlobRecord(t *testing.T, blobCID string) []byte {
	t.Helper()
	// Map keys in DAG-CBOR order: shorter first, then bytewise.
	var b bytes.Buffer
	text := func(s string) {
		if len(s) >= 24 {
			b.WriteByte(0x78)
			b.WriteByte(byte(len(s)))
		} else {
			b.WriteByte(0x60 | byte(len(s)))
		}
		b.WriteString(s)
	}
	b.WriteByte(0xa2)
	text("img")
	b.WriteByte(0xa2)
	text("cid")
	text(blobCID)
	text("mimeType")
	text("image/png")
	text("$type")
	text("x")
	return b.Bytes()
}

func TestRunCountsEveryCategory(t *testing.T) {
	path := fixture(t)
	before := fileHash(t, path)

	db, err := Open(SQLite, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r, err := Run(context.Background(), db, SQLite)
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]int{
		// blocks: CIDv0 + blake3; repos: CIDv0 root; records.cid: Qm... string.
		KeyCIDUnparseable: 4,
		// 1 MiB + 1 of data, and a section one byte over; not the one at the limit.
		KeyBlockOverMaxSize:  2,
		KeyBlockHashMismatch: 1,
		KeyBlockStrictReject: 1,
		// tagged record; float64 space record (atdata only).
		KeyRecordCocoonUnreadable: 2,
		// float32 (fallback), unsorted (atdata), tagged (nobody).
		KeyRecordStrictReject: 3,
		// float32 (atmos cannot decode), float64 1.5 (atmos cannot render).
		KeyRecordNeedsFallback: 2,
		// float32 and unsorted: cocoon reads them today, Step 3 does not.
		// float64 1.5 is kept (stored floats are allowed).
		KeyRecordStep3Refuses: 2,
		KeyRecordLegacyBlob:   1,
		// float32 and unsorted (atmos cannot decode), float64 1.5 and 2.0
		// (atmos cannot render).
		KeyRecordJSONDiffers:  4,
		KeyEventNonEmptyBlobs: 1,
		KeyEventEmptyBlocks:   1,
		// garbage commit; NULL type.
		KeyEventRoundTrip: 2,
		// did:plc:abc's root is a record block (no version: only indigo
		// decodes it); did:plc:old's CIDv0 root has no block. did:plc:new
		// has no root yet and is skipped.
		KeyHeadCommitDiffers: 2,
	}
	for _, k := range Keys {
		got := r.Categories[k].Flagged
		if got != want[k] {
			t.Errorf("%s: flagged %d, want %d (samples %q)", k, got, want[k], r.Categories[k].Samples)
		}
	}
	if len(r.MissingTables) != 0 {
		t.Errorf("missing tables %v, want none", r.MissingTables)
	}
	// Each verdict must be attributed to the right record, so Step 3 knows
	// what cocoon's reader has to keep accepting.
	for key, wantReasons := range map[string][]string{
		KeyRecordStrictReject: {
			"floatN not allowed in DAG-CBOR; cocoon reads it only via the go-ipld-cbor fallback",
			"map keys not sorted (DAG-CBOR requires sorted keys); cocoon reads it with indigo atdata",
			"cocoon cannot read it either",
		},
		KeyRecordNeedsFallback: {"atmos cannot decode it", "atmos decodes but cannot render it"},
		KeyRecordJSONDiffers:   {"atmos cannot decode", "atmos cannot render"},
	} {
		for _, want := range wantReasons {
			found := 0
			for reason, n := range r.Categories[key].Reasons {
				if strings.Contains(reason, want) {
					found += n
				}
			}
			if found == 0 {
				t.Errorf("%s: no reason contains %q: %v", key, want, r.Categories[key].Reasons)
			}
		}
	}

	if after := fileHash(t, path); after != before {
		t.Fatal("inspection changed the database file")
	}
}

func TestOpenSQLiteIsReadOnly(t *testing.T) {
	path := fixture(t)
	before := fileHash(t, path)
	db, err := Open(SQLite, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("DELETE FROM blocks"); err == nil {
		t.Fatal("write succeeded on the inspection connection")
	}
	if _, err := db.Exec("CREATE TABLE t (x int)"); err == nil {
		t.Fatal("schema change succeeded on the inspection connection")
	}
	if after := fileHash(t, path); after != before {
		t.Fatal("database file changed")
	}
}

func TestOpenSQLiteDoesNotCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.db")
	if _, err := Open(SQLite, path); err == nil {
		t.Fatal("opened a database that does not exist")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("Open created %s", path)
	}
}

func TestRunReportsMissingTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.db")
	gdb, err := gorm.Open(sqlite.Open(path), &gorm.Config{Logger: gormlogger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.AutoMigrate(&models.Block{}); err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := gdb.DB()
	_ = sqlDB.Close()

	db, err := Open(SQLite, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r, err := Run(context.Background(), db, SQLite)
	if err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"event_records", "records", "repos", "space_records"} {
		found := false
		for _, m := range r.MissingTables {
			found = found || m == tbl
		}
		if !found {
			t.Errorf("missing table %s not reported: %v", tbl, r.MissingTables)
		}
	}
}

func TestOpenPostgresRequiresURL(t *testing.T) {
	if _, err := Open(Postgres, "host=localhost dbname=cocoon"); err == nil {
		t.Fatal("accepted a non-URL postgres target, which would bypass the read-only option")
	}
}

// TestPostgres runs against a disposable Postgres given by
// COCOON_TEST_POSTGRES_URL (it creates and fills cocoon's tables there). It is
// skipped otherwise, including in CI.
func TestPostgres(t *testing.T) {
	url := os.Getenv("COCOON_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("COCOON_TEST_POSTGRES_URL not set")
	}
	gdb, err := gorm.Open(postgres.Open(url), &gorm.Config{Logger: gormlogger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	all := []any{&models.Repo{}, &models.Block{}, &models.Record{}, &models.PublicBlobRef{},
		&models.Blob{}, &models.EventRecord{}, &models.SpaceRecord{}, &models.SpaceRecordBlob{}, &models.SpaceRecordOplog{}}
	if err := gdb.Migrator().DropTable(all...); err != nil {
		t.Fatal(err)
	}
	if err := gdb.AutoMigrate(all...); err != nil {
		t.Fatal(err)
	}
	cidv0 := mustHex("1220" + strings.Repeat("ab", 32))
	unsorted := mustHex("a2" + "6524747970656178" + "6166" + "01")
	if err := gdb.Create(&models.Block{Did: "did:plc:abc", Cid: cidv0, Rev: "r", Value: []byte{1}}).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&models.Record{Did: "did:plc:abc", Nsid: "x", Rkey: "u",
		Cid: cidOf(cid.DagCBOR, unsorted).String(), Value: unsorted}).Error; err != nil {
		t.Fatal(err)
	}

	db, err := Open(Postgres, url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("DELETE FROM blocks"); err == nil {
		t.Fatal("write succeeded on the inspection connection")
	}
	r, err := Run(context.Background(), db, Postgres)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Categories[KeyCIDUnparseable].Flagged; got != 1 {
		t.Errorf("unparseable CIDs: %d, want 1", got)
	}
	if got := r.Categories[KeyRecordStrictReject].Flagged; got != 1 {
		t.Errorf("strict rejects: %d, want 1", got)
	}
	var n int64
	if err := gdb.Model(&models.Block{}).Count(&n).Error; err != nil || n != 1 {
		t.Fatalf("blocks after inspection: %d (%v), want 1", n, err)
	}

	// A table the role cannot read must fail the run, not look absent. Roles
	// belong to the server, not the database, so a fixed name would collide with
	// a run against another database.
	role := fmt.Sprintf("cocoon_inspect_limited_%d", time.Now().UnixNano())
	for _, q := range []string{
		"CREATE ROLE " + role + " LOGIN PASSWORD 'limited'",
		"GRANT USAGE ON SCHEMA public TO " + role,
		"GRANT SELECT ON ALL TABLES IN SCHEMA public TO " + role,
		"REVOKE SELECT ON event_records FROM " + role,
	} {
		if err := gdb.Exec(q).Error; err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() {
		for _, q := range []string{"DROP OWNED BY " + role, "DROP ROLE " + role} {
			if err := gdb.Exec(q).Error; err != nil {
				t.Errorf("%s: %v", q, err)
			}
		}
	})
	u, err := neturl.Parse(url)
	if err != nil {
		t.Fatal(err)
	}
	u.User = neturl.UserPassword(role, "limited")
	limited, err := Open(Postgres, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer limited.Close()
	if _, err := Run(context.Background(), limited, Postgres); err == nil || !strings.Contains(err.Error(), "event_records") {
		t.Fatalf("Run with an unreadable event_records = %v, want a permission error", err)
	}
}

// walFixture is fixture() switched to WAL journal mode, as cocoon runs SQLite.
// Closing the last connection checkpoints and removes the -wal file, which is
// the state a ".backup" copy is in.
func walFixture(t *testing.T) string {
	t.Helper()
	path := fixture(t)
	gdb, err := gorm.Open(sqlite.Open(path), &gorm.Config{Logger: gormlogger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	var mode string
	if err := gdb.Raw("PRAGMA journal_mode=WAL").Scan(&mode).Error; err != nil || mode != "wal" {
		t.Fatalf("journal_mode=%q err=%v", mode, err)
	}
	sqlDB, _ := gdb.DB()
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func dirListing(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func inspectPath(t *testing.T, path string) *Report {
	t.Helper()
	db, err := Open(SQLite, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r, err := Run(context.Background(), db, SQLite)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A WAL-mode copy is read without creating -wal or -shm files beside it.
func TestSQLiteWALCopyLeavesNoSidecars(t *testing.T) {
	path := walFixture(t)
	dir := filepath.Dir(path)
	before, hash := dirListing(t, dir), fileHash(t, path)
	r := inspectPath(t, path)
	if r.Categories[KeyRecordStrictReject].Flagged == 0 {
		t.Fatal("inspection of the WAL copy found nothing; it did not read the data")
	}
	if after := dirListing(t, dir); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("directory changed: before %v after %v", before, after)
	}
	if fileHash(t, path) != hash {
		t.Fatal("database file changed")
	}
}

// A copy on read-only storage can be inspected.
func TestSQLiteReadOnlyDirectory(t *testing.T) {
	path := walFixture(t)
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	if f, err := os.Create(filepath.Join(dir, "probe")); err == nil {
		_ = f.Close()
		t.Skip("directory is still writable (running as root?)")
	}
	if r := inspectPath(t, path); r.Categories[KeyBlockStrictReject].Scanned == 0 {
		t.Fatal("no blocks scanned")
	}
}

// Uncommitted WAL frames would be ignored by an immutable open, and usually
// mean the file is live, so Open refuses.
func TestSQLiteRefusesNonEmptyWAL(t *testing.T) {
	path := walFixture(t)
	if err := os.WriteFile(path+"-wal", []byte("frames"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(SQLite, path); err == nil || !strings.Contains(err.Error(), "-wal is not empty") {
		t.Fatalf("Open = %v, want a non-empty -wal refusal", err)
	}
}
