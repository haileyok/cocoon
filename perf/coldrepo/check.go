package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"os"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/server"
	"github.com/haileyok/cocoon/sqlite_blockstore"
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
	missing, extra, checked, wrong, rows := 0, 0, 0, 0, 0
	for _, r := range repos {
		links, recs, err := readLinks(gdb, r.Did, r.Root)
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
		for _, raw := range stored {
			c, err := cbor.ParseCIDBytes(raw)
			if err == nil {
				have[c] = true
			}
			if err != nil || links[c] == 0 {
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
	fmt.Printf("%d repos, %d checked with %d counts; %d blocks missing, %d blocks or counts too many, %d repos or counts wrong\n", len(repos), checked, rows, missing, extra, wrong)
	if missing+wrong > 0 {
		os.Exit(1)
	}
}

// readLinks returns how many links the repo has to each block, and its records.
func readLinks(gdb *gorm.DB, did string, rawRoot []byte) (map[cbor.CID]int64, map[string]string, error) {
	bs := sqlite_blockstore.NewReadOnly(context.Background(), did, db.NewDB(gdb))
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
