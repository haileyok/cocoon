package server

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"gorm.io/gorm"
)

// rowsOf is every row of the tables a record write touches, as text.
func rowsOf(t *testing.T, gdb *gorm.DB) []string {
	t.Helper()
	var out []string
	for _, table := range []string{"repos", "blocks", "records", "blobs", "blob_parts", "public_blob_refs", "public_blob_indices", "event_records"} {
		var rows []map[string]any
		if err := gdb.Table(table).Find(&rows).Error; err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			out = append(out, fmt.Sprintf("%s %v", table, r))
		}
	}
	slices.Sort(out)
	return out
}

// A record's blobs are checked inside the write's transaction, after blocks
// and earlier records of the batch have been stored. A refusal there undoes
// all of it, and the repair of a broken tree that came with it.
func TestModelRefusedBlobLeavesNothing(t *testing.T) {
	missing := 12 // from here on a blob is named as it is, uploaded or not
	for missing%len(modelBlobs()) != len(modelBlobs())-1 {
		missing++ // the last blob, which this test never uploads
	}
	for _, tc := range []struct {
		name   string
		writes []mWrite
		want   string
	}{
		{"a second write of the key names a missing blob", []mWrite{
			{Action: "update", Key: 1, Val: 2, Blobs: []int{1}}, {Action: "update", Key: 1, Val: 3, Blobs: []int{missing}}}, "BlobNotFound"},
		{"a second write of the key has the wrong type", []mWrite{
			{Action: "update", Key: 1, Val: 2}, {Action: "update", Key: 1, Val: 3, Blobs: []int{1}, BadRef: 1}}, "InvalidMimeType"},
		{"created and then updated with the wrong size", []mWrite{
			{Action: "create", Key: 3, Val: 2, Blobs: []int{1}}, {Action: "update", Key: 3, Val: 3, Blobs: []int{1}, BadRef: 2}}, "InvalidSize"},
		{"deleted, then created with a missing blob", []mWrite{
			{Action: "delete", Key: 1}, {Action: "create", Key: 1, Val: 3, Blobs: []int{missing}}}, "BlobNotFound"},
		{"another key after one that was fine", []mWrite{
			{Action: "create", Key: 3, Val: 2, Blobs: []int{1}}, {Action: "create", Coll: 1, Key: 3, Val: 3, Blobs: []int{missing}}}, "BlobNotFound"},
	} {
		for _, broken := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, repair=%t", tc.name, broken), func(t *testing.T) {
				eachBackend(t, func(t *testing.T, backend string) {
					defer fatalFailure(t)
					mdb, done := newSeqRunner(t, backend).open()
					defer done()
					w := newWorld(t, mdb, 1)
					defer func() { w.stopEvts() }()
					a := w.accts[0]
					w.apply(mOp{Kind: "upload", A: 0}, map[string]int{})
					w.quiet("put", single("put", 1, 0, 0)...)
					w.quiet("delete", single("delete", 3, 0)...)
					w.quiet("delete", mWrite{Action: "delete", Coll: 1, Key: 3})
					w.apply(mOp{Kind: "upload", A: 1}, map[string]int{})
					if broken {
						w.quiet("break-tree")
						if !a.broken {
							t.Fatal("the tree is not broken")
						}
					}

					op := mOp{Kind: "batch", Writes: tc.writes}
					before := rowsOf(t, mdb.gdb)
					req, _ := w.writeRequest(a, op)
					if got := w.session(context.Background(), a, req); got.code != 400 || got.error() != tc.want {
						t.Fatalf("got %s, want 400 %s", got, tc.want)
					}
					w.expectEvents(nil)
					if after := rowsOf(t, mdb.gdb); !slices.Equal(before, after) {
						t.Errorf("the refused write changed the database: %d rows before, %d after", len(before), len(after))
					}
					// The server goes on as if it had never been asked.
					w.checkAll()
					w.quiet("batch", mWrite{Action: "update", Key: 1, Val: 4, Blobs: []int{1}}, mWrite{Action: "create", Key: 3, Val: 1})
					if a.broken {
						t.Error("the next write did not repair the tree")
					}
					w.checkAll()
				})
			})
		}
	}
}
