package server

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"gorm.io/gorm/clause"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
)

// storeRecord writes what gorm would, for a new record and over an old one, so that a
// column added to models.Record isn't forgotten there.
func TestStoreRecord(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		mdb := signupDBs(t, backend)()
		d := db.NewDB(mdb.gdb)
		history := func(store func(models.Record) error) (rows []models.Record) {
			for version, subject := range []any{map[string]any{"uri": "at://did:plc:one/app.bsky.feed.post/1"}, map[string]any{"uri": "at://did:plc:two/app.bsky.feed.post/2"}, "none"} {
				r := models.Record{Nsid: "app.bsky.feed.like", Value: migrationCBOR(t, map[string]any{"$type": "app.bsky.feed.like", "subject": subject})}
				for f := range reflect.TypeFor[models.Record]().NumField() { // the keys, and whatever other text columns there are
					field := reflect.TypeFor[models.Record]().Field(f)
					if v := reflect.ValueOf(&r).Elem().Field(f); v.Kind() == reflect.String && v.Len() == 0 {
						if v.SetString(field.Name); !strings.Contains(field.Tag.Get("gorm"), "primaryKey") {
							v.SetString(field.Name + strconv.Itoa(version))
						}
					}
				}
				var got []models.Record
				if err := errors.Join(store(r), mdb.gdb.Find(&got).Error); err != nil || len(got) != 1 {
					t.Fatalf("version %d: %d records: %v", version, len(got), err)
				}
				rows = append(rows, got[0])
			}
			if err := mdb.gdb.Exec("DELETE FROM records").Error; err != nil {
				t.Fatal(err)
			}
			return rows
		}
		ours := history(func(r models.Record) error { return storeRecord(t.Context(), d, r) })
		gorms := history(func(r models.Record) error {
			return d.Create(t.Context(), &r, []clause.Expression{clause.OnConflict{
				Columns: []clause.Column{{Name: "did"}, {Name: "nsid"}, {Name: "rkey"}}, UpdateAll: true,
			}}).Error
		})
		if !reflect.DeepEqual(ours, gorms) {
			t.Errorf("gorm stores %+v\nand storeRecord %+v", gorms, ours)
		}
		if gorms[0].Backlink == nil || gorms[1].Backlink == nil || *gorms[0].Backlink == *gorms[1].Backlink {
			t.Error("the test shows nothing about backlinks")
		}
	})
}
