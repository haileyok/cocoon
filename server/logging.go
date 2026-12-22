package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"syscall"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/logging"
	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/labstack/echo/v4"
	"github.com/labstack/gommon/log"
	slogecho "github.com/samber/slog-echo"
)

// newRequestLogger logs one record per request, like slogecho.New, but never
// with an empty message: slog-echo uses the status text for error responses,
// and Go has none for codes such as a proxied upstream's 520. For the server's
// own logger requestLines does that, with the same lines in a seventh of the time.
// No server that serves has another, only tests and create-agent: slog-echo's
// writer hides the connection from http.ResponseController, so a proxied answer
// that is cut off looks complete.
func newRequestLogger(logger *slog.Logger) echo.MiddlewareFunc {
	if lines := logging.LinesOf(logger); lines != nil {
		return requestLines(logger, lines)
	}
	config := slogecho.DefaultConfig()
	config.WithCustomMessage = requestLogMessage
	return slogecho.NewWithConfig(logger.With("component", "slogecho"), config)
}

func requestLogMessage(c echo.Context, err error) string {
	// slog-echo passes an HTTPError's string message, or the error itself.
	if err != nil {
		if msg := err.Error(); msg != "" {
			return msg
		}
		return "request failed"
	}
	status := c.Response().Status
	if status < http.StatusBadRequest {
		return "Incoming request"
	}
	if text := http.StatusText(status); text != "" {
		return text
	}
	return fmt.Sprintf("HTTP %d", status)
}

// logText is s for the log, or its beginning. Clients can send texts of many KB, some of
// them without a login.
func logText(s string) string { return untrusted.ShortText(s, 300) }

// echoLogger sends echo's own logging (echo internals and e.Logger()) to
// slog instead of echo's separate JSON format. Calls below the wrapped
// logger's level are dropped, as they were before.
type echoLogger struct {
	echo.Logger
	logger *slog.Logger
}

func newEchoLogger(logger *slog.Logger, inner echo.Logger) echo.Logger {
	return &echoLogger{Logger: inner, logger: logger.With("component", "echo")}
}

// emit must be called directly from the exported methods, so that the
// recorded source is their caller.
func (l *echoLogger) emit(lvl log.Lvl, level slog.Level, msg string) {
	// Print has no level (0) and, as in echo's logger, is never filtered.
	if (lvl != 0 && lvl < l.Level()) || !l.logger.Enabled(context.Background(), level) {
		return
	}
	var pcs [1]uintptr
	runtime.Callers(3, pcs[:])
	r := slog.NewRecord(time.Now(), level, msg, pcs[0])
	_ = l.logger.Handler().Handle(context.Background(), r)
}

func (l *echoLogger) Print(i ...any) {
	l.emit(0, slog.LevelInfo, fmt.Sprint(i...))
}

func (l *echoLogger) Printf(format string, args ...any) {
	l.emit(0, slog.LevelInfo, fmt.Sprintf(format, args...))
}

func (l *echoLogger) Printj(j log.JSON) {
	l.emit(0, slog.LevelInfo, fmt.Sprint(j))
}

func (l *echoLogger) Debug(i ...any) {
	l.emit(log.DEBUG, slog.LevelDebug, fmt.Sprint(i...))
}

func (l *echoLogger) Debugf(format string, args ...any) {
	l.emit(log.DEBUG, slog.LevelDebug, fmt.Sprintf(format, args...))
}

func (l *echoLogger) Debugj(j log.JSON) {
	l.emit(log.DEBUG, slog.LevelDebug, fmt.Sprint(j))
}

func (l *echoLogger) Info(i ...any) {
	l.emit(log.INFO, slog.LevelInfo, fmt.Sprint(i...))
}

func (l *echoLogger) Infof(format string, args ...any) {
	l.emit(log.INFO, slog.LevelInfo, fmt.Sprintf(format, args...))
}

func (l *echoLogger) Infoj(j log.JSON) {
	l.emit(log.INFO, slog.LevelInfo, fmt.Sprint(j))
}

func (l *echoLogger) Warn(i ...any) {
	l.emit(log.WARN, slog.LevelWarn, fmt.Sprint(i...))
}

func (l *echoLogger) Warnf(format string, args ...any) {
	l.emit(log.WARN, slog.LevelWarn, fmt.Sprintf(format, args...))
}

func (l *echoLogger) Warnj(j log.JSON) {
	l.emit(log.WARN, slog.LevelWarn, fmt.Sprint(j))
}

func (l *echoLogger) Error(i ...any) {
	l.emit(log.ERROR, slog.LevelError, fmt.Sprint(i...))
}

func (l *echoLogger) Errorf(format string, args ...any) {
	l.emit(log.ERROR, slog.LevelError, fmt.Sprintf(format, args...))
}

func (l *echoLogger) Errorj(j log.JSON) {
	l.emit(log.ERROR, slog.LevelError, fmt.Sprint(j))
}

// connectionClosed reports whether err says that the other side has closed the connection.
// One that is only slow gives a timeout.
func connectionClosed(err error) bool {
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, net.ErrClosed)
}

// clientClosedRequest answers 499 instead of 500 when a handler fails because
// its client went away: the request context is cancelled, so the database
// call or upstream request it was making returned context.Canceled. Errors
// helpers.ServerError already wrote are handled there.
func clientClosedRequest(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		err := next(c)
		if err != nil && !c.Response().Committed && errors.Is(c.Request().Context().Err(), context.Canceled) {
			return echo.NewHTTPError(helpers.StatusClientClosedRequest, "client closed request")
		}
		return err
	}
}
