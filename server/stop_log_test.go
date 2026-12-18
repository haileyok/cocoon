package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/logging"
)

type logLine struct {
	Level  string `json:"level"`
	Msg    string `json:"msg"`
	Source string `json:"source"`
	Trace  struct {
		SQL   string `json:"sql"`
		Error string `json:"error"`
	} `json:"trace"`
}

func logLines(t *testing.T, buf *bytes.Buffer) (lines []logLine) {
	t.Helper()
	for line := range strings.Lines(buf.String()) {
		var l logLine
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatalf("%v: %s", err, line)
		}
		lines = append(lines, l)
	}
	return lines
}

// A stop cuts off queries of background work, which is no error. Everything else that
// ends a query still is one.
func TestGormLoggerAtStop(t *testing.T) {
	atStop := func(ctx context.Context) context.Context {
		ctx, stop := context.WithCancel(ctx)
		stop()
		return untilStop(ctx)
	}
	running := func() context.Context { return untilStop(context.Background()) }
	cancelled := func(ctx context.Context) context.Context {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		return ctx
	}
	late := func(ctx context.Context) context.Context {
		ctx, cancel := context.WithTimeout(ctx, -time.Second)
		cancel()
		return ctx
	}
	child := func(ctx context.Context) context.Context {
		ctx, cancel := context.WithTimeout(ctx, time.Hour)
		t.Cleanup(cancel)
		return ctx
	}
	for _, tt := range []struct {
		name  string
		ctx   context.Context
		level string
	}{
		{"the stop", atStop(context.Background()), "DEBUG"},
		{"the stop, with a timeout of the work's own", child(atStop(context.Background())), "DEBUG"},
		{"a client that left", cancelled(context.Background()), "ERROR"},
		{"a request's timeout", late(context.Background()), "ERROR"},
		{"background work that was given up", cancelled(running()), "ERROR"},
		{"a timeout of background work", late(running()), "ERROR"},
		{"a timeout of background work before the stop", func() context.Context {
			ctx, stop := context.WithCancel(context.Background())
			ctx = late(untilStop(ctx))
			stop()
			return ctx
		}(), "ERROR"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			gdb := gormLoggingTo(t, logging.New(&buf, slog.LevelDebug))
			if err := gdb.WithContext(tt.ctx).Exec("UPDATE repos SET did = did").Error; err == nil {
				t.Fatal("the query succeeded")
			}
			lines := logLines(t, &buf)
			if len(lines) != 1 || lines[0].Level != tt.level || lines[0].Trace.SQL == "" || lines[0].Trace.Error == "" {
				t.Fatalf("want one line at %s with the statement and its error, got %s", tt.level, buf.String())
			}
			if !strings.Contains(lines[0].Source, "stop_log_test.go:") {
				t.Errorf("source = %q, want where the query was made", lines[0].Source)
			}

			buf.Reset()
			gdb = gormLoggingTo(t, logging.New(&buf, slog.LevelInfo))
			_ = gdb.WithContext(tt.ctx).Exec("UPDATE repos SET did = did").Error
			if got, want := buf.Len() > 0, tt.level == "ERROR"; got != want {
				t.Errorf("at info: logged = %v, want %v: %s", got, want, buf.String())
			}
		})
	}

	t.Run("another error at the stop", func(t *testing.T) {
		var buf bytes.Buffer
		l := NewGormLogger(logging.New(&buf, slog.LevelInfo))
		statement := func() (string, int64) { return "UPDATE repos SET did = did", 0 }
		l.Trace(atStop(context.Background()), time.Now(), statement, errors.New("disk I/O error"))
		if lines := logLines(t, &buf); len(lines) != 1 || lines[0].Level != "ERROR" {
			t.Errorf("want one line at ERROR, got %s", buf.String())
		}
	})
}

func gormLoggingTo(t *testing.T, logger *slog.Logger) *gorm.DB {
	t.Helper()
	return newTestServer(t).db.Client().Session(&gorm.Session{Logger: NewGormLogger(logger)})
}

// The stop comes at each query of the background work in turn, and the log never has a
// warning or an error of it.
func TestRoutinesAtStop(t *testing.T) {
	for name, routine := range map[string]func(*Server, context.Context){
		"spaces migration":    (*Server).spacesMigrationRoutine,
		"oauth token cleanup": (*Server).oauthTokenCleanupRoutine,
		"account cleanup":     (*Server).accountCleanupRoutine,
		"account deletions":   (*Server).accountDeletionRoutine,
		"session prune":       (*Server).sessionPruneRoutine,
		"check of the repos":  (*Server).checkReposRoutine,
		"last blocks":         (*Server).unpackRoutine,
		"space notifications": (*Server).retrySpaceNotifications,
	} {
		t.Run(name, func(t *testing.T) {
			for at := 1; ; at++ {
				var buf bytes.Buffer
				s := newTestServer(t)
				s.logger = logging.New(&buf, slog.LevelWarn)
				s.db = db.NewDB(s.db.Client().Session(&gorm.Session{Logger: NewGormLogger(s.logger)}))
				s.config.SpacesMigration.State = spacesMigrationEnabled
				s.spacesMigration = newSpacesMigrationPublisher(s.config.SpacesMigration)
				ctx, stop := backgroundUntilStop()
				var queries atomic.Int64
				onQuery(t, s.db.Client(), func(context.Context) {
					if queries.Add(1) == int64(at) {
						stop()
					}
				})
				idle := time.AfterFunc(300*time.Millisecond, stop) // it waits for its next turn
				routine(s, ctx)
				idle.Stop()
				stop()
				if buf.Len() > 0 {
					t.Errorf("the stop came at query %d and was logged:\n%s", at, buf.String())
				}
				if queries.Load() < int64(at) {
					if at == 1 {
						t.Fatal("it made no query")
					}
					return
				}
			}
		})
	}
}

// onQuery calls f with the context of each query before it is made.
func onQuery(t *testing.T, gdb *gorm.DB, f func(context.Context)) {
	t.Helper()
	call := func(tx *gorm.DB) { f(tx.Statement.Context) }
	c := gdb.Callback()
	for _, err := range []error{
		c.Query().Before("*").Register("test:stop", call), c.Row().Before("*").Register("test:stop", call),
		c.Raw().Before("*").Register("test:stop", call), c.Create().Before("*").Register("test:stop", call),
		c.Update().Before("*").Register("test:stop", call), c.Delete().Before("*").Register("test:stop", call),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// The work that goes on without a request gets its context from these. They have to say
// that it's the stop which ends it.
func TestStopMarksItsContexts(t *testing.T) {
	check := func(t *testing.T, ctx context.Context, stop func()) {
		t.Helper()
		if stopped(ctx) {
			t.Error("cut off before the stop")
		}
		stop()
		if !stopped(ctx) {
			t.Error("the stop isn't seen as one")
		}
	}
	t.Run("server", func(t *testing.T) {
		s := newServerFromArgs(t, "stop")
		ctx, stop := context.WithCancel(t.Context())
		listened := false
		s.listen = func(ctx context.Context, _ string) (net.Listener, error) {
			listened = true
			check(t, ctx, stop)
			return nil, ctx.Err()
		}
		if err := s.Serve(ctx); err != nil || !listened {
			t.Errorf("Serve: listened = %v, %v", listened, err)
		}
	})
	t.Run("account deletions", func(t *testing.T) {
		var d accountDeletions
		ctx, end, ok := d.begin()
		if !ok {
			t.Fatal("no deletion may begin")
		}
		check(t, ctx, d.stop)
		end()
	})
	t.Run("import", func(t *testing.T) {
		var q importQueue
		ctx, end := q.detach(t.Context())
		defer end()
		check(t, ctx, q.stop)
	})
	t.Run("retries of space notifications", func(t *testing.T) {
		s := newTestServer(t)
		asked := make(chan context.Context, 100)
		onQuery(t, s.db.Client(), func(ctx context.Context) {
			asked <- ctx
			<-ctx.Done()
		})
		s.startSpaceWorkers()
		check(t, <-asked, s.stopRetries)
	})
	t.Run("space job", func(t *testing.T) {
		s := newTestServer(t)
		job := s.reserveSpaceJob()
		defer job.release()
		check(t, s.spaceJobs.parent, s.spaceJobs.cancel)
	})
}
