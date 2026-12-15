// Command atmos-compat-inspect reports, read-only, which data in a cocoon
// database the jcalabro/atmos libraries would handle differently from indigo.
// It is a migration aid. It lives in the compat module (compat/go.mod), which
// keeps indigo out of the cocoon binary's dependencies.
//
// Run it against a copy of the database, never the live one:
//
//	sqlite3 /data/cocoon.db ".backup /tmp/cocoon-copy.db"
//	cd compat && go run ./cmd/atmos-compat-inspect -db-type sqlite -db /tmp/cocoon-copy.db
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/haileyok/cocoon/compat/atmoscompat/inspect"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "atmos-compat-inspect:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("atmos-compat-inspect", flag.ContinueOnError)
	dbType := fs.String("db-type", "sqlite", "database type: sqlite or postgres")
	dbPath := fs.String("db", "", "sqlite database file (opened read-only)")
	dbURL := fs.String("database-url", "", "postgres:// URL (sessions are forced read-only)")
	asJSON := fs.Bool("json", false, "print the full report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var target string
	switch inspect.Dialect(*dbType) {
	case inspect.SQLite:
		target = *dbPath
		if target == "" {
			return fmt.Errorf("-db is required for sqlite")
		}
	case inspect.Postgres:
		target = *dbURL
		if target == "" {
			return fmt.Errorf("-database-url is required for postgres")
		}
	default:
		return fmt.Errorf("unknown -db-type %q", *dbType)
	}

	db, err := inspect.Open(inspect.Dialect(*dbType), target)
	if err != nil {
		return err
	}
	defer db.Close()

	r, err := inspect.Run(context.Background(), db, inspect.Dialect(*dbType))
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	printText(out, r)
	return nil
}

func printText(w io.Writer, r *inspect.Report) {
	fmt.Fprintf(w, "dialect: %s\n", r.Dialect)
	if len(r.MissingTables) > 0 {
		fmt.Fprintf(w, "missing tables (skipped): %v\n", r.MissingTables)
	}
	for _, k := range inspect.Keys {
		c := r.Categories[k]
		fmt.Fprintf(w, "\n%-44s %d flagged / %d scanned\n", k, c.Flagged, c.Scanned)
		reasons := make([]string, 0, len(c.Reasons))
		for reason := range c.Reasons {
			reasons = append(reasons, reason)
		}
		sort.Slice(reasons, func(i, j int) bool { return c.Reasons[reasons[i]] > c.Reasons[reasons[j]] })
		for _, reason := range reasons {
			fmt.Fprintf(w, "    %6d  %s\n", c.Reasons[reason], reason)
		}
		for _, s := range c.Samples {
			fmt.Fprintf(w, "    e.g. %s\n", s)
		}
	}
}
