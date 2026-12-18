package server

import (
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
)

// Space lists are in byte order on Postgres whatever locale the database has,
// as they are on SQLite and in the reference, and listRecords still reads them
// off an index.
func TestSpaceListsInByteOrderOnPostgres(t *testing.T) {
	pg := postgresTestDB(t)
	if err := migrateSpaceTables(pg, slog.Default()); err != nil {
		t.Fatal(err)
	}
	// What these columns would be in a database created with an English locale.
	for _, column := range []string{"space_records.uri", "spaces.uri", "memberspace_members.member_did"} {
		table, name, _ := strings.Cut(column, ".")
		if err := pg.Exec(`ALTER TABLE ` + table + ` ALTER COLUMN ` + name + ` TYPE text COLLATE "en-x-icu"`).Error; err != nil {
			t.Fatal(err)
		}
	}

	const did, space = "did:plc:alice", "at:space/did:plc:alice/com.example.group/main"
	st := (&Server{}).spaceStore(pg, did)
	want := []string{"-", "A", "Z", "a", "b"} // by byte; in English - a A b Z
	for _, k := range []string{"b", "Z", "a", "-", "A"} {
		for _, row := range []any{
			&models.SpaceRecord{Uri: space + "/" + did + "/com.example.note/" + k, Did: did, Space: space, Collection: "com.example.note", Rkey: k, Cid: "cid", Value: []byte{0}, RepoRev: "rev", IndexedAt: "now"},
			&models.Space{Uri: space + k, Did: did, Type: "com.example.group", Authority: did, CreatedAt: "now"},
			&models.MemberspaceMember{Did: did, Space: space, MemberDid: "did:web:" + k},
		} {
			if err := pg.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
	}

	// page reads a list one item at a time, each page from the last item.
	page := func(t *testing.T, next func(cursor string) string) (got []string) {
		for cursor := ""; len(got) < 10; {
			if cursor = next(cursor); cursor == "" {
				break
			}
			got = append(got, cursor[strings.LastIndexAny(cursor, "/:")+1:])
		}
		return got
	}
	for name, next := range map[string]func(cursor string) string{
		"records, newest first": func(cursor string) string {
			rows, err := st.listRecords(space, 1, cursor, "", false)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 {
				return ""
			}
			return rows[0].Uri
		},
		"spaces": func(cursor string) string {
			rows, err := st.listSpaces(1, cursor, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 {
				return ""
			}
			return rows[0].Uri
		},
		"members": func(cursor string) string {
			rows, err := st.listMembers(space, 1, cursor)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 {
				return ""
			}
			return rows[0].MemberDid
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := page(t, next)
			for i := range got {
				got[i] = strings.TrimPrefix(got[i], "main")
			}
			if name == "records, newest first" {
				slices.Reverse(got)
			}
			if !slices.Equal(got, want) {
				t.Errorf("order %q, want %q", got, want)
			}
		})
	}

	t.Run("records off an index", func(t *testing.T) {
		if err := pg.Exec(`INSERT INTO space_records (uri, did, space, collection, rkey, cid, value, repo_rev, indexed_at)
			SELECT ? || g, ?, ?, 'com.example.bulk', g, 'cid', 'x', 'rev', 'now' FROM generate_series(1, 20000) g`,
			space+"/"+did+"/com.example.bulk/", did, space).Error; err != nil {
			t.Fatal(err)
		}
		if err := pg.Exec("ANALYZE space_records").Error; err != nil {
			t.Fatal(err)
		}
		var sqlText string
		var vars []any
		if err := watched(pg).Callback().Query().After("gorm:query").Register("test:capture", func(db *gorm.DB) {
			sqlText, vars = db.Statement.SQL.String(), db.Statement.Vars
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.listRecords(space, 50, space+"/x", "", false); err != nil {
			t.Fatal(err)
		}
		var plan []string
		if err := pg.Raw("EXPLAIN "+sqlText, vars...).Scan(&plan).Error; err != nil {
			t.Fatal(err)
		}
		if p := strings.Join(plan, "\n"); !strings.Contains(p, "idx_space_record_uri_bytes") || strings.Contains(p, "Sort") {
			t.Errorf("plan:\n%s", p)
		}
	})
}
