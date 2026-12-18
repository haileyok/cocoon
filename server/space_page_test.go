package server

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/models"
)

// A page of large records is shorter than the limit instead of failing, and
// its cursor leads to the rest.
func TestSpacePageOfLargeRecords(t *testing.T) {
	const most = 3 // rows that fit in one answer
	fits := func(limit, rows int) (*sqliteread.Rows, error) {
		if min(limit, rows) > most {
			return nil, fmt.Errorf("reading: %w", sqliteread.ErrTooLarge)
		}
		b := sqliteread.NewBuilder()
		for i := range min(limit, rows) {
			if err := b.Add([]any{i}); err != nil {
				t.Fatal(err)
			}
		}
		return b.Rows(), nil
	}
	for _, tc := range []struct{ limit, rows, want, wantLimit int }{
		{1, 10, 1, 1}, {3, 10, 3, 3}, {4, 10, 2, 2}, {1000, 10, 3, 3}, {1000, 3, 3, 1000}, {1000, 0, 0, 1000},
	} {
		rows, limit, err := readPage(tc.limit, func(limit int) (*sqliteread.Rows, error) { return fits(limit, tc.rows) })
		if err != nil || rows.Len() != tc.want || limit != tc.wantLimit {
			t.Errorf("limit %d of %d: %d rows, limit %d, %v; want %d, %d", tc.limit, tc.rows, rows.Len(), limit, err, tc.want, tc.wantLimit)
		}
	}
	if _, _, err := readPage(5, func(int) (*sqliteread.Rows, error) { return nil, sqliteread.ErrTooLarge }); !errors.Is(err, sqliteread.ErrTooLarge) {
		t.Errorf("one row that is too large: %v", err)
	}
	if _, _, err := readPage(5, func(int) (*sqliteread.Rows, error) { return nil, errInjected }); err != errInjected {
		t.Errorf("another error: %v", err)
	}
}

// Through the server, with more than sqliteread.MaxBytes of records.
func TestSpacePagesBeyondTheLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("writes 160 MB")
	}
	p := newSpaceNet(t).newPDS()
	alice := p.createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	mustOK(t, doWrite(alice, sp, writeOpts{rkey: "r000"}))
	var first models.SpaceRecord
	var op models.SpaceRecordOplog
	gdb := p.s.db.Client()
	if err := errors.Join(gdb.Where("space = ?", sp).Take(&first).Error, gdb.Where("space = ?", sp).Take(&op).Error); err != nil {
		t.Fatal(err)
	}
	// 160 values of 1 MB that don't decode: the records are left out, and the
	// ops come without them, so that the answers stay small.
	const n = 160
	value := make([]byte, 1<<20)
	for i := 1; i <= n; i++ {
		r, o := first, op
		r.Rkey = fmt.Sprintf("r%03d", i)
		r.Uri, r.Value = first.Uri[:len(first.Uri)-4]+r.Rkey, value
		o.Uri, o.Rkey, o.Idx = r.Uri, r.Rkey, op.Idx+i
		if err := errors.Join(gdb.Create(&r).Error, gdb.Create(&o).Error); err != nil {
			t.Fatal(err)
		}
	}
	for _, nsid := range []string{"listRecords", "listRepoOps"} {
		params := map[string]string{"space": sp, "repo": alice.did, "limit": "1000"}
		pages, ops := 0, []string{}
		for {
			r := mustOK(t, alice.get("com.atproto.space."+nsid, params))
			pages++
			for _, name := range []string{"records", "ops"} {
				items, _ := r.body[name].([]any)
				for _, item := range items {
					ops = append(ops, item.(map[string]any)["rkey"].(string))
				}
			}
			if r.str("cursor") == "" {
				break
			}
			params["cursor"] = r.str("cursor")
		}
		want := []string{"r000"} // the only one that decodes
		if nsid == "listRepoOps" {
			want = nil
			for i := range n + 1 {
				want = append(want, fmt.Sprintf("r%03d", i))
			}
		}
		if pages < 2 || pages > 4 || !slices.Equal(ops, want) {
			t.Errorf("%s: %d pages with %d items, want %d: %.300v", nsid, pages, len(ops), len(want), ops)
		}
	}
}
