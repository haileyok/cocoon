package server

import (
	"context"
	"database/sql"
	"log/slog"
	"strings"
)

// stopKey is the key of the context that a stop of the server cancels.
type stopKey struct{}

// untilStop marks ctx as one that a stop of the server cancels. Contexts made from it
// have the mark too.
func untilStop(ctx context.Context) context.Context {
	return context.WithValue(ctx, stopKey{}, ctx)
}

// backgroundUntilStop returns a context for work that no request waits for. The stop of
// the server has to call cancel.
func backgroundUntilStop() (ctx context.Context, cancel context.CancelFunc) {
	ctx, cancel = context.WithCancel(context.Background())
	return untilStop(ctx), cancel
}

// stopped reports whether ctx has the mark of untilStop and the stop has come.
func stopped(ctx context.Context) bool {
	marked, ok := ctx.Value(stopKey{}).(context.Context)
	return ok && marked.Err() != nil
}

// stopLogHandler is for gorm's logger, which reports each query that ends with an error.
// Those that a stop cut off are done again after the next start, so they are logged at
// debug: whoever finds errors in the log at each restart stops looking for real ones. A
// timeout, a client that left and any other error stay as they are.
type stopLogHandler struct{ slog.Handler }

func (h stopLogHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level > slog.LevelDebug && stopped(ctx) && isCancellation(r) {
		r.Level = slog.LevelDebug
		if !h.Enabled(ctx, r.Level) {
			return nil
		}
	}
	return h.Handler.Handle(ctx, r)
}

func (h stopLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return stopLogHandler{h.Handler.WithAttrs(attrs)}
}

func (h stopLogHandler) WithGroup(name string) slog.Handler {
	return stopLogHandler{h.Handler.WithGroup(name)}
}

// isCancellation reports whether the error in gorm's record comes from a cancelled
// context. database/sql can roll a transaction back before its next query sees that. gorm
// hands on the error's text only.
func isCancellation(r slog.Record) bool {
	text := traced(r, "error")
	return strings.Contains(text, context.Canceled.Error()) || strings.Contains(text, sql.ErrTxDone.Error())
}

// traced returns what gorm's record says about its statement under key, or "".
func traced(r slog.Record, key string) (value string) {
	r.Attrs(func(a slog.Attr) bool {
		if a.Key != "trace" || a.Value.Kind() != slog.KindGroup {
			return true
		}
		for _, f := range a.Value.Group() {
			if f.Key == key {
				value = f.Value.String()
			}
		}
		return false
	})
	return value
}
