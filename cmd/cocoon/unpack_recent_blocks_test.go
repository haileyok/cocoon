package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/recentblocks"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"github.com/urfave/cli/v2"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// The way back without the server: the command says what is left, moves it, and can be run
// on any database and as often as one likes.
func TestUnpackRecentBlocksCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cocoon.db")
	database, err := gorm.Open(sqlite.Open(path), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := database.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	run := func(want string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		app := &cli.App{Writer: &out, Commands: []*cli.Command{runUnpackRecentBlocks}, Flags: []cli.Flag{&cli.StringFlag{Name: "db-name"}}}
		if err := app.Run(append([]string{"cocoon", "--db-name", path, "unpack-recent-blocks"}, args...)); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), want) {
			t.Fatalf("it says %q, want %q", out.String(), want)
		}
	}
	// An older version's database.
	if err := database.AutoMigrate(&models.Repo{}, &models.Block{}, &models.RepeatedRecord{}, &models.EventRecord{}); err != nil {
		t.Fatal(err)
	}
	run("0 accounts are left")
	run("Done. 0 accounts are left", "--confirm")

	if err := database.AutoMigrate(&models.RecentBlocks{}); err != nil {
		t.Fatal(err)
	}
	for _, did := range []string{"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"} {
		commit := []byte("the commit of " + did)
		root := cbor.ComputeCID(cbor.CodecDagCBOR, commit)
		data, err := recentblocks.Encode(recentblocks.Row{Entries: []recentblocks.Entry{{Kind: recentblocks.Commit, Rev: "3kaaaaaaaaa22", CID: root, Data: commit}}}, 500)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range []any{&models.Repo{Did: did, Email: did, Root: root.Bytes(), Rev: "3kaaaaaaaaa22"}, &models.RecentBlocks{Did: did, Root: root.Bytes(), Data: data}} {
			if err := database.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	run("DRY RUN: 2 accounts are left")
	run("Done. 0 accounts are left", "--confirm")
	run("DRY RUN: 0 accounts are left")
	// Nobody can say what this one is, but no repo lacks anything.
	if err := database.Create(&models.RecentBlocks{Did: "did:plc:cccccccccccccccccccccccc", Root: []byte{1}, Data: []byte{2}}).Error; err != nil {
		t.Fatal(err)
	}
	run("No repo needs them", "--confirm")
	run("Done. 0 accounts are left, and any version can be started", "--confirm")
	// The command moves blocks only. The rest is for the server to finish.
	if err := database.AutoMigrate(&models.UnfinishedImport{}, &models.AccountDeletion{}); err != nil {
		t.Fatal(err)
	}
	run("Done. 0 accounts are left, and any version can be started", "--confirm")
	if err := database.Create(&models.UnfinishedImport{Did: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}).Error; err != nil {
		t.Fatal(err)
	}
	run("(imports: 1, deletions of accounts: 0)", "--confirm")
	var blocks []models.Block
	if err := database.Find(&blocks).Error; err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 2 || blocks[0].Rev != "3kaaaaaaaaa22" || !strings.HasPrefix(string(blocks[0].Value), "the commit of did:plc:") {
		t.Fatalf("the blocks are %+v", blocks)
	}
}
