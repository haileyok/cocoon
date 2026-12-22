package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"os"

	"github.com/haileyok/cocoon/internal/recentblocks"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/server"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// check reads every repo in a stopped cocoon's SQLite database from its head and
// compares the stored blocks with those that it links: which are missing, which
// have no link, and whether repeated_records is right where a write would go by
// it. With -records it also compares the records with what a client wrote.
func check(args []string) {
	fl := flag.NewFlagSet("check", flag.ExitOnError)
	path := fl.String("db", "", "database file")
	recordsFile := fl.String("records", "", "JSON: DID to path to the record's CID")
	_ = fl.Parse(args)
	gdb, err := gorm.Open(sqlite.New(sqlite.Config{DriverName: server.SQLiteDriverName, DSN: "file:" + *path + "?mode=ro"}), &gorm.Config{})
	if err != nil {
		log.Fatal(err)
	}
	var want map[string]map[string]string
	if *recordsFile != "" {
		b, err := os.ReadFile(*recordsFile)
		if err == nil {
			err = json.Unmarshal(b, &want)
		}
		if err != nil {
			log.Fatal(err)
		}
	}
	var repos []struct {
		Did, Rev string
		Root     []byte
	}
	if err := gdb.Raw("SELECT did, rev, root FROM repos WHERE length(root) > 0").Scan(&repos).Error; err != nil {
		log.Fatal(err)
	}
	hasCounts := gdb.Migrator().HasTable(&models.RepeatedRecord{})
	missing, extra, checked, wrong, rows, inRows := 0, 0, 0, 0, 0, 0
	for _, r := range repos {
		row, err := readRow(gdb, r.Did, r.Root)
		if err != nil {
			wrong++
			log.Printf("%s: %v", r.Did, err)
			continue
		}
		inRows += len(row)
		links, recs, err := readLinks(gdb, r.Did, r.Root, row)
		if err != nil {
			wrong++
			log.Printf("%s: %v", r.Did, err)
			continue
		}
		var stored [][]byte
		if err := gdb.Raw("SELECT cid FROM blocks WHERE did = ?", r.Did).Scan(&stored).Error; err != nil {
			log.Fatal(err)
		}
		have := map[cbor.CID]bool{}
		// A block of the row may be in blocks too, with a link of its own there.
		inBlocks := map[string]bool{}
		for _, raw := range stored {
			inBlocks[string(raw)] = true
		}
		inRow := map[cbor.CID]int64{}
		for _, e := range row {
			if have[e.CID] = true; e.Kind == recentblocks.Node || inBlocks[string(e.CID.Bytes())] {
				inRow[e.CID]++
			}
			if links[e.CID] == 0 {
				extra++
			}
		}
		for _, raw := range stored {
			c, err := cbor.ParseCIDBytes(raw)
			if err == nil {
				have[c] = true
			}
			if err != nil || links[c] == inRow[c] {
				extra++
			}
		}
		for c, n := range links {
			if !have[c] {
				missing++
				log.Printf("%s: block %s has %d links and is missing", r.Did, c, n)
			}
		}
		if want != nil && !maps.Equal(recs, want[r.Did]) {
			wrong++
			log.Printf("%s: has %d records, want %d, or others", r.Did, len(recs), len(want[r.Did]))
		}
		if !hasCounts {
			continue
		}
		var at string
		if err := gdb.Raw("SELECT checked_rev FROM repos WHERE did = ?", r.Did).Scan(&at).Error; err != nil {
			log.Fatal(err)
		}
		if at != r.Rev {
			continue
		}
		checked++
		var counts []models.RepeatedRecord
		if err := gdb.Find(&counts, "did = ?", r.Did).Error; err != nil {
			log.Fatal(err)
		}
		got := map[cbor.CID]int64{}
		for _, row := range counts {
			c, err := cbor.ParseCIDBytes(row.Cid)
			if err != nil {
				log.Fatal(err)
			}
			got[c] = row.Links
		}
		rows += len(got)
		for c, n := range links {
			n -= inRow[c] // such a link isn't counted
			if n > 1 && got[c] < n {
				wrong++
				log.Printf("%s: block %s has %d links, but a count of %d", r.Did, c, n, got[c])
			}
			if n < 2 {
				n = 0
			}
			if got[c] > n {
				extra++ // a count that is too high only leaves the block behind
			}
		}
	}
	fmt.Printf("%d repos, %d checked with %d counts; %d blocks missing, %d blocks or counts too many, %d repos or counts wrong; %d blocks in rows of recent_blocks\n", len(repos), checked, rows, missing, extra, wrong, inRows)
	if missing+wrong > 0 {
		os.Exit(1)
	}
}

// readRow returns the blocks of the account's row in recent_blocks.
func readRow(gdb *gorm.DB, did string, root []byte) (entries []recentblocks.Entry, err error) {
	if !gdb.Migrator().HasTable(&models.RecentBlocks{}) {
		return nil, nil
	}
	var row models.RecentBlocks
	if err := gdb.Raw("SELECT root, data FROM recent_blocks WHERE did = ?", did).Scan(&row).Error; err != nil || row.Data == nil {
		return nil, err
	}
	if !bytes.Equal(row.Root, root) {
		return nil, errors.New("its row in recent_blocks is of another head")
	}
	content, err := recentblocks.Decode(row.Root, row.Data)
	if err != nil {
		return nil, err
	}
	if content.After != "" {
		var newer int64
		if err := gdb.Raw("SELECT COUNT(*) FROM blocks WHERE did = ? AND rev > ?", did, content.After).Scan(&newer).Error; err != nil {
			return nil, err
		}
		if newer > 0 {
			return nil, fmt.Errorf("its row in recent_blocks says that it has all since %s, but %d newer blocks are elsewhere", content.After, newer)
		}
	}
	return content.Entries, recentblocks.Check(content.Entries)
}

// blockStore reads blocks, and those of the row first.
type blockStore struct {
	*mst.MemBlockStore
	gdb *gorm.DB
	did string
}

func (s blockStore) GetBlock(c cbor.CID) ([]byte, error) {
	if b, err := s.MemBlockStore.GetBlock(c); err == nil {
		return b, nil
	}
	var block models.Block
	if err := s.gdb.Raw("SELECT value FROM blocks WHERE did = ? AND cid = ?", s.did, c.Bytes()).Scan(&block).Error; err != nil {
		return nil, err
	}
	if block.Value == nil {
		return nil, fmt.Errorf("%w: %s", mst.ErrBlockNotFound, c)
	}
	return block.Value, nil
}

// readLinks returns how many links the repo has to each block, and its records.
func readLinks(gdb *gorm.DB, did string, rawRoot []byte, row []recentblocks.Entry) (map[cbor.CID]int64, map[string]string, error) {
	bs := blockStore{mst.NewMemBlockStore(), gdb, did}
	for _, e := range row {
		if err := bs.PutBlock(e.CID, e.Data); err != nil {
			return nil, nil, err
		}
	}
	root, err := cbor.ParseCIDBytes(rawRoot)
	if err != nil {
		return nil, nil, err
	}
	commit, err := repocore.ReadCommit(bs, root)
	if err != nil {
		return nil, nil, err
	}
	tree := mst.LoadTree(bs, commit.Data)
	links, recs := map[cbor.CID]int64{root: 1}, map[string]string{}
	return links, recs, errors.Join(tree.LoadAll(), repocore.WalkNodes(bs, commit.Data, func(c cbor.CID) { links[c]++ }, func(key string, c cbor.CID) {
		links[c]++
		recs[key] = c.String()
	}))
}
