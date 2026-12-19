package server

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The first slow statements of a minute have a line each, and the others one together, which
// comes also if no other statement does. Failures are not limited.
func TestSlowStatementsAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		out, read := &lockedBuffer{}, 0
		l := NewGormLogger(slog.New(slog.NewTextHandler(out, nil)))
		run := func(sql string, took time.Duration, err error) {
			l.Trace(t.Context(), time.Now().Add(-took), func() (string, int64) { return sql, 1 }, err)
		}
		lines := func(what string, want int, contains ...string) {
			t.Helper()
			synctest.Wait()
			text := out.String()[read:]
			read += len(text)
			got := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
			if n := strings.Count(text, "\n"); n != want {
				t.Fatalf("%s: %d lines, want %d\n%s", what, n, want, text)
			}
			for _, s := range contains {
				if !strings.Contains(got[len(got)-1], s) {
					t.Errorf("%s: %q isn't in the last line: %s", what, s, got[len(got)-1])
				}
			}
		}
		for i := range slowLines {
			run(fmt.Sprintf("SELECT %d", i), time.Second, nil)
		}
		lines("the first", slowLines, "level=WARN", "component=gorm", fmt.Sprintf("SELECT %d", slowLines-1))
		run("SELECT more", 2*time.Second, nil)
		run("SELECT slowest", 3*time.Second, nil)
		run("SELECT last", time.Second, nil)
		run("SELECT quick", time.Millisecond, nil)
		lines("too many", 0)
		run("SELECT broken", 5*time.Second, errors.New("disk I/O error"))
		lines("a failure", 1, "level=ERROR", "disk I/O error")
		time.Sleep(slowWindow)
		lines("after the minute", 1, "level=WARN", "component=gorm", "statements=3", "slowest=3s", `sql="SELECT slowest"`)
		time.Sleep(slowWindow)
		lines("without others", 0)
		run("SELECT again", time.Second, nil)
		lines("in a later minute", 1, "SELECT again")
		time.Sleep(slowWindow)
		lines("and no line about none", 0)

		// The minute is that of the first of them, whenever the others come.
		for range slowLines {
			run("SELECT first", time.Second, nil)
		}
		lines("the first again", slowLines)
		time.Sleep(slowWindow / 2)
		run("SELECT later", time.Second, nil)
		time.Sleep(slowWindow / 2)
		lines("at the end of the minute", 1, "statements=1")
		for range slowLines + 1 {
			run("SELECT next", time.Second, nil)
		}
		lines("in the next minute", slowLines)
		time.Sleep(slowWindow * 3 / 4)
		lines("before its end", 0)
		time.Sleep(slowWindow / 4)
		lines("at its end", 1, "statements=1")
	})
}
