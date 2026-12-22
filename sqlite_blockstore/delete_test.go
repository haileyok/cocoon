package sqlite_blockstore

import (
	"fmt"
	"math/bits"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"gorm.io/gorm"
)

func testBlocks(prefix string, n int) []carutil.Block {
	out := make([]carutil.Block, n)
	for i := range out {
		data := fmt.Appendf(nil, "%s-%d", prefix, i)
		out[i] = carutil.Block{CID: cbor.ComputeCID(cbor.CodecDagCBOR, data), Data: data}
	}
	return out
}

// DeleteRaw deletes the blocks named, of this account only, in as few
// statements as it takes and in few different ones.
func TestDeleteRaw(t *testing.T) {
	d := openTestDB(t)
	var statements []string
	if err := d.Client().Callback().Raw().After("gorm:raw").Register("test:statements", func(tx *gorm.DB) {
		statements = append(statements, tx.Statement.SQL.String())
	}); err != nil {
		t.Fatal(err)
	}
	forms := map[string]bool{}
	for _, n := range []int{0, 1, 2, 3, 5, 6, 7, 8, 9, 100, 255, 256, 257, 700} {
		mine, theirs, kept := testBlocks("a", n), testBlocks("a", n), testBlocks("kept", 20)
		a, b := New(t.Context(), "did:plc:a", d), New(t.Context(), "did:plc:b", d)
		for bs, blocks := range map[*SqliteBlockstore][]carutil.Block{a: slices.Concat(mine, kept), b: theirs} {
			if err := bs.PutMany(blocks); err != nil {
				t.Fatal(err)
			}
		}
		statements = nil
		var cids [][]byte
		for _, b := range mine {
			cids = append(cids, b.CID.Bytes())
		}
		if err := a.DeleteRaw(t.Context(), cids); err != nil {
			t.Fatal(err)
		}
		if want := (n + maxDeletes - 1) / maxDeletes; len(statements) != want {
			t.Errorf("%d blocks: %d statements, want %d", n, len(statements), want)
		}
		for _, s := range statements {
			forms[s] = true
		}
		for did, want := range map[string]int{"did:plc:a": len(kept), "did:plc:b": n} {
			var left []models.Block
			if err := d.Client().Where("did = ?", did).Find(&left).Error; err != nil {
				t.Fatal(err)
			}
			if len(left) != want || did == "did:plc:a" && slices.ContainsFunc(left, func(b models.Block) bool { return !strings.HasPrefix(string(b.Value), "kept") }) {
				t.Errorf("%d blocks: %s has %d left, want %d", n, did, len(left), want)
			}
		}
		if _, err := New(t.Context(), "did:plc:a", d).GetBlock(kept[0].CID); err != nil {
			t.Error(err)
		}
		if err := d.Client().Where("1 = 1").Delete(&models.Block{}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if most := bits.Len(maxDeletes); len(forms) > most {
		t.Errorf("%d different statements, want at most %d", len(forms), most)
	}
}

// SQLite looks each block up by did and cid, also when its statistics say that
// an account has so few blocks that the index on (did, rev) would do.
func TestDeleteRawPlan(t *testing.T) {
	d := openTestDB(t)
	for i := range 500 {
		if err := New(t.Context(), fmt.Sprintf("did:plc:small%d", i), d).PutMany(testBlocks("small", 2)); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Client().Exec("ANALYZE").Error; err != nil {
		t.Fatal(err)
	}
	if err := New(t.Context(), "did:plc:big", d).PutMany(testBlocks("big", 2000)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 2, 8, 64, maxDeletes} {
		var plan []string
		rows, err := d.Client().Raw("EXPLAIN QUERY PLAN DELETE FROM blocks WHERE did = 'did:plc:big' AND cid IN (x'00'" + strings.Repeat(", x'00'", n-1) + ")").Rows()
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		rows.Close()
		if !slices.ContainsFunc(plan, regexp.MustCompile(`^SEARCH blocks USING INDEX sqlite_autoindex_blocks_1 \(did=\? AND cid=\?\)$`).MatchString) {
			t.Errorf("%d blocks: %v", n, plan)
		}
	}
}
