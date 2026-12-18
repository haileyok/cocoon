package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"flag"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/server"
	"github.com/urfave/cli/v2"
)

// noDatabase are the commands that don't open the database.
var noDatabase = []string{"create-rotation-key", "create-private-jwk"}

// commandArgs are what a command asks for before it opens the database.
var commandArgs = map[string][]string{
	"create-agent":   {"--handle", "agent.pds.test", "--no-recovery-key"},
	"gc-repos":       {"--dids", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"},
	"recommit-repos": {"--dids", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"},
	"reset-password": {"--did", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"},
}

// needsDatabase is a database for commands to open. state returns all that they could change
// in it before they refuse to go on.
type needsDatabase struct {
	flags []string
	exec  func(statement string, args ...any)
	state func() string
}

// context is what a command would get for the database.
func (d needsDatabase) context() *cli.Context {
	flags := flag.NewFlagSet("test", flag.ContinueOnError)
	for i := 0; i < len(d.flags); i += 2 {
		flags.String(d.flags[i][2:], d.flags[i+1], "")
	}
	return cli.NewContext(cli.NewApp(), flags, nil)
}

func eachNeedsBackend(t *testing.T, fn func(t *testing.T, newDatabase func(t *testing.T) needsDatabase)) {
	open := func(t *testing.T, driver, dsn string) *sql.DB {
		t.Helper()
		conn, err := sql.Open(driver, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	run := func(t *testing.T, conn *sql.DB) func(string, ...any) {
		return func(statement string, args ...any) {
			t.Helper()
			if _, err := conn.ExecContext(context.WithoutCancel(t.Context()), statement, args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("sqlite", func(t *testing.T) {
		fn(t, func(t *testing.T) needsDatabase {
			dir := t.TempDir()
			path := filepath.Join(dir, "cocoon.db")
			// Without a WAL, so that a write would be in the file.
			conn := open(t, server.SQLiteDriverName, path)
			run(t, conn)("CREATE TABLE lexicons (id TEXT)")
			return needsDatabase{[]string{"--db-type", "sqlite", "--db-name", path}, run(t, conn), func() string {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				files, err := filepath.Glob(path + "*")
				if err != nil {
					t.Fatal(err)
				}
				return strings.Join(files, " ") + string(data)
			}}
		})
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("COCOON_TEST_POSTGRES_URL")
		if dsn == "" {
			t.Skip("set COCOON_TEST_POSTGRES_URL to a disposable PostgreSQL database")
		}
		fn(t, func(t *testing.T) needsDatabase {
			address, err := url.Parse(dsn)
			if err != nil {
				t.Fatal("invalid COCOON_TEST_POSTGRES_URL") // Do not print credentials.
			}
			schema := "cocoon_needs_" + strings.ReplaceAll(uuid.New().String(), "-", "")
			admin := open(t, "pgx", dsn)
			run(t, admin)("CREATE SCHEMA " + schema)
			t.Cleanup(func() { run(t, admin)("DROP SCHEMA " + schema + " CASCADE") })
			query := address.Query()
			query.Set("search_path", schema)
			address.RawQuery = query.Encode()
			conn := open(t, "pgx", address.String())
			return needsDatabase{[]string{"--db-type", "postgres", "--database-url", address.String()}, run(t, conn), func() string {
				var tables string
				if err := conn.QueryRowContext(t.Context(), "SELECT COALESCE(string_agg(table_name || '.' || column_name, ' ' ORDER BY table_name, column_name), '') FROM information_schema.columns WHERE table_schema = $1", schema).Scan(&tables); err != nil {
					t.Fatal(err)
				}
				return tables
			}}
		})
	})
}

// runCommand runs a command of cocoon's as a process of its own.
func runCommand(t *testing.T, database needsDatabase, name string) (output string, code int) {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	// Without the keys, so a server that opens the database stops right after that.
	args := append([]string{"-test.run=^TestCLIProcess$", "--", "--did", "did:web:pds.test", "--hostname", "pds.test", "--contact-email", "admin@pds.test",
		"--admin-password", "synthetic-admin-password", "--session-secret", "synthetic-session-secret", "--addr", "127.0.0.1:0", "--metrics-listen-address", "",
		"--rotation-key-path", filepath.Join(dir, "no-rotation-key"), "--jwk-path", filepath.Join(dir, "no-jwk")}, database.flags...)
	cmd := exec.CommandContext(ctx, os.Args[0], append(append(args, name), commandArgs[name]...)...)
	cmd.Dir = dir
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "COCOON_") && !strings.HasPrefix(entry, "DATABASE_URL=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "COCOON_TEST_CLI_PROCESS=1")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return out.String(), cmd.ProcessState.ExitCode()
}

// The server and every command leave a database alone if it needs something that this version
// doesn't know, or if they can't find out. They say so in one line and fail. If it needs
// nothing, they go on.
func TestDatabaseNeeds(t *testing.T) {
	const table = "CREATE TABLE database_needs (name TEXT PRIMARY KEY, hint TEXT)"
	for state, tc := range map[string]struct {
		prepare func(needsDatabase)
		want    []string // in the line that says why; none if the database can be opened
	}{
		"no table":       {func(needsDatabase) {}, nil},
		"an empty table": {func(d needsDatabase) { d.exec(table) }, nil},
		"a name": {func(d needsDatabase) {
			d.exec(table)
			d.exec("INSERT INTO database_needs VALUES ('later-thing', $1)", "To go back, run\ncocoon undo-later-thing\x1b[31m with the later version."+strings.Repeat(" more", 1000))
		}, []string{"only a later version of cocoon can open this database", "later-thing", "To go back, run cocoon undo-later-thing"}},
		"a name without a hint": {func(d needsDatabase) {
			d.exec(table)
			d.exec("INSERT INTO database_needs VALUES ('later-thing', NULL)")
		}, []string{"only a later version of cocoon can open this database", "later-thing"}},
		"a table that can't be read": {func(d needsDatabase) { d.exec("CREATE TABLE database_needs (something_else TEXT)") },
			[]string{"finding out whether this version can open the database"}},
	} {
		t.Run(state, func(t *testing.T) {
			eachNeedsBackend(t, func(t *testing.T, newDatabase func(t *testing.T) needsDatabase) {
				for _, command := range newApp().Commands {
					if slices.Contains(noDatabase, command.Name) {
						continue
					}
					t.Run(command.Name, func(t *testing.T) {
						database := newDatabase(t)
						tc.prepare(database)
						before := database.state()
						output, code := runCommand(t, database, command.Name)
						var said []string
						for line := range strings.Lines(output) {
							if strings.Contains(line, "can open this database") || strings.Contains(line, "can open the database") {
								said = append(said, line)
							}
						}
						if tc.want == nil {
							if len(said) > 0 {
								t.Errorf("it refused: %s", said)
							}
							if command.Name == "run" && !strings.Contains(output, "no-rotation-key") {
								t.Errorf("it stopped before it got to the keys: %s", output)
							}
							return
						}
						if code != 1 {
							t.Errorf("exit code %d, want 1", code)
						}
						if len(said) != 1 || len(said[0]) > 1500 || strings.Contains(said[0], "\x1b") {
							t.Fatalf("it has to say why in one line of a limited length: %q", output)
						}
						for _, want := range tc.want {
							if !strings.Contains(said[0], want) {
								t.Errorf("it doesn't say %q: %s", want, said[0])
							}
						}
						if database.state() != before {
							t.Error("it changed the database")
						}
					})
				}
			})
		})
	}
}

// A command that undoes something isn't kept from it, but from all else.
func TestNewDbUndoes(t *testing.T) {
	eachNeedsBackend(t, func(t *testing.T, newDatabase func(t *testing.T) needsDatabase) {
		database := newDatabase(t)
		open := func(undoes ...string) error {
			gdb, err := newDb(database.context(), undoes...)
			if err != nil {
				return err
			}
			conn, err := gdb.DB()
			if err != nil {
				return err
			}
			return conn.Close()
		}
		database.exec("CREATE TABLE database_needs (name TEXT PRIMARY KEY, hint TEXT)")
		database.exec("INSERT INTO database_needs VALUES ('later-thing', 'Undo it.')")
		if err := open(); err == nil {
			t.Error("a command that doesn't know the name opened the database")
		}
		if err := open("later-thing"); err != nil {
			t.Error(err)
		}
		database.exec("INSERT INTO database_needs VALUES ('another-thing', 'Undo that too.')")
		if err := open("later-thing"); err == nil || strings.Contains(err.Error(), "later-thing") || !strings.HasSuffix(err.Error(), `"another-thing". Undo that too.`) {
			t.Errorf("with another name: %v", err)
		}
		if err := open("later-thing", "another-thing"); err != nil {
			t.Error(err)
		}
	})
}

// If nobody can tell whether there is such a table, that isn't the same as none.
func TestDatabaseNeedsUnknown(t *testing.T) {
	eachNeedsBackend(t, func(t *testing.T, newDatabase func(t *testing.T) needsDatabase) {
		database := newDatabase(t)
		gdb, err := newDb(database.context())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := db.CheckNeeds(gdb.WithContext(ctx)); !errors.Is(err, context.Canceled) {
			t.Errorf("a check that couldn't ask says %v", err)
		}
		conn, err := gdb.DB()
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
