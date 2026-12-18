package sqlite_blockstore

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func openTestDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "b.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.AutoMigrate(&models.Repo{}, &models.Block{}, &models.RecentBlocks{}); err != nil {
		t.Fatal(err)
	}
	return db.NewDB(gdb)
}

// TestPutManyMatchesPutBlock writes the same blocks with PutMany and with a
// PutBlock per block, over existing rows (an upsert) and across several
// statement batches, and checks both leave the same rows: same did, cid and
// value, in the same rev order, with revs strictly increasing.
func TestPutManyMatchesPutBlock(t *testing.T) {
	ctx := context.Background()
	mk := func(n, from int) []carutil.Block {
		out := make([]carutil.Block, n)
		for i := range out {
			data := []byte(fmt.Sprintf("block-%d", from+i))
			out[i] = carutil.Block{CID: cbor.ComputeCID(cbor.CodecDagCBOR, data), Data: data}
		}
		return out
	}
	first, second := mk(30, 0), append(mk(10, 20), mk(500, 1000)...) // second overlaps first

	dump := func(d *db.DB) []models.Block {
		var rows []models.Block
		if err := d.Client().Order("rev asc").Find(&rows).Error; err != nil {
			t.Fatal(err)
		}
		return rows
	}
	many, single := openTestDB(t), openTestDB(t)
	for _, batch := range [][]carutil.Block{first, second} {
		if err := New(ctx, "did:plc:a", many).PutMany(batch); err != nil {
			t.Fatal(err)
		}
		bs := New(ctx, "did:plc:a", single)
		for _, b := range batch {
			if err := bs.PutBlock(b.CID, b.Data); err != nil {
				t.Fatal(err)
			}
		}
	}
	got, want := dump(many), dump(single)
	if len(got) != 530 || len(got) != len(want) {
		t.Fatalf("PutMany left %d rows, PutBlock %d, want 530", len(got), len(want))
	}
	for i := range got {
		if got[i].Did != want[i].Did || !bytes.Equal(got[i].Cid, want[i].Cid) || !bytes.Equal(got[i].Value, want[i].Value) {
			t.Fatalf("row %d differs: PutMany %s/%x, PutBlock %s/%x", i, got[i].Did, got[i].Cid, want[i].Did, want[i].Cid)
		}
		if i > 0 && got[i].Rev <= got[i-1].Rev {
			t.Fatalf("PutMany revs not increasing at row %d: %s after %s", i, got[i].Rev, got[i-1].Rev)
		}
	}
}

// A store made with AtRev writes every block with that rev, also one that was
// stored before with another.
func TestAtRev(t *testing.T) {
	d := openTestDB(t)
	blocks := make([]carutil.Block, 3)
	for i := range blocks {
		data := []byte(fmt.Sprintf("block-%d", i))
		blocks[i] = carutil.Block{CID: cbor.ComputeCID(cbor.CodecDagCBOR, data), Data: data}
	}
	if err := New(t.Context(), "did:plc:a", d).PutMany(blocks[:1]); err != nil {
		t.Fatal(err)
	}
	const rev = "3l3qo2vutsx22"
	bs := New(t.Context(), "did:plc:a", d).AtRev(rev)
	if err := bs.PutMany(blocks[:2]); err != nil {
		t.Fatal(err)
	}
	if err := bs.PutBlock(blocks[2].CID, blocks[2].Data); err != nil {
		t.Fatal(err)
	}
	var revs []string
	if err := d.Client().Raw("SELECT rev FROM blocks").Scan(&revs).Error; err != nil {
		t.Fatal(err)
	}
	if len(revs) != 3 || revs[0] != rev || revs[1] != rev || revs[2] != rev {
		t.Fatalf("revs %v, want three times %s", revs, rev)
	}
}
