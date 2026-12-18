package server

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// A stop signal that arrives while a migration statement is running must cancel
// it, rather than wait for every migration to finish.
func TestServeStopsDuringMigration(t *testing.T) {
	// One table per migration path: the main schema and the space tables.
	for _, table := range []string{"actors", "spaces"} {
		t.Run(table, func(t *testing.T) {
			s := newTestServer(t)
			s.echo = echo.New()
			s.httpd = &http.Server{Addr: "127.0.0.1:0"}
			s.listen = func(context.Context, string) (net.Listener, error) {
				t.Error("a stopped server must not listen")
				return nil, net.ErrClosed
			}
			if err := s.db.Client().Migrator().DropTable(table); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reached, stopped := false, false
			afterStop := 0
			count := func(*gorm.DB) {
				if stopped {
					afterStop++
				}
			}
			watched(s.db.Client()).Callback().Raw().Before("gorm:raw").Register("test:count_raw", count)
			watched(s.db.Client()).Callback().Row().Before("gorm:row").Register("test:count_row", count)
			err := watched(s.db.Client()).Callback().Raw().Before("gorm:raw").Register("test:stop", func(tx *gorm.DB) {
				if !strings.HasPrefix(tx.Statement.SQL.String(), "CREATE TABLE `"+table+"`") {
					return
				}
				reached = true
				cancel()
				stopped = true
				select {
				case <-tx.Statement.Context.Done():
				case <-time.After(time.Second):
					t.Error("the migration statement did not see the cancellation")
				}
			})
			if err != nil {
				t.Fatal(err)
			}

			if err := s.Serve(ctx); err != nil {
				t.Fatalf("stopping during a migration must be clean: %v", err)
			}
			if !reached {
				t.Fatal("test never reached the migration")
			}
			if afterStop != 0 {
				t.Fatalf("%d statements ran after the stop", afterStop)
			}
			if s.db.Client().Migrator().HasTable(table) {
				t.Fatalf("%s was created after the stop", table)
			}
		})
	}
}
