package db

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
)

// CheckNeeds returns an error if the database needs something that this version doesn't
// know (see models.DatabaseNeed), or if that can't be found out. It writes nothing. Whoever
// opens a database calls it before anything else. known are the names that the caller
// doesn't mind: a command that undoes something passes the name of that.
func CheckNeeds(gdb *gorm.DB, known ...string) error {
	// Not Migrator().HasTable, which takes a failure for a no.
	table := "SELECT COUNT(*) FROM sqlite_master WHERE name = 'database_needs'"
	if gdb.Name() == "postgres" {
		table = "SELECT COUNT(to_regclass('database_needs'))"
	}
	var tables int
	if err := gdb.Raw(table).Scan(&tables).Error; err != nil {
		return fmt.Errorf("finding out whether this version can open the database: %w", err)
	}
	if tables == 0 {
		return nil
	}
	var needs []models.DatabaseNeed
	if err := gdb.Raw("SELECT name, hint FROM database_needs ORDER BY name").Scan(&needs).Error; err != nil {
		return fmt.Errorf("finding out whether this version can open the database: %w", err)
	}
	var names, hints []string
	for _, n := range needs {
		if !slices.Contains(known, n.Name) {
			names, hints = append(names, fmt.Sprintf("%q", n.Name)), append(hints, n.Hint)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return fmt.Errorf("only a later version of cocoon can open this database, as it needs %s. %s", oneLine(strings.Join(names, ", "), 200), oneLine(strings.Join(hints, " "), 800))
}

// oneLine returns s, which can be anything, fit for a line of a log or a terminal, and no
// longer than limit.
func oneLine(s string, limit int) string {
	runes := []rune(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s))
	if len(runes) > limit {
		return string(runes[:limit]) + "..."
	}
	return string(runes)
}
