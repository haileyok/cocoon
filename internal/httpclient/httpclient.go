// Package httpclient holds cocoon's outbound HTTP client defaults. It
// reproduces indigo's util.RobustHTTPClient exactly (retry count, backoff,
// retry policy, 30s timeout, slog adapter) so that dropping indigo does not
// change how cocoon talks to PLC, DID hosts or relays.
package httpclient

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/hashicorp/go-cleanhttp"
	"github.com/hashicorp/go-retryablehttp"
)

// ISO8601 is the timestamp layout indigo's httpclient.ISO8601 used for firehose
// event times: millisecond precision, literal Z. The Z is not a zone verb, so
// a time must be in UTC before it is formatted with it; use FormatISO8601.
const ISO8601 = "2006-01-02T15:04:05.000Z"

// FormatISO8601 formats t in UTC with the ISO8601 layout. Formatting a local
// time with the layout directly would label local time as UTC.
func FormatISO8601(t time.Time) string {
	return t.UTC().Format(ISO8601)
}

// Robust returns a client that retries transport errors and 5xx responses
// (except 501) up to 3 times with 1s-10s exponential backoff, does not retry
// 429, and gives up with an error rather than a response once retries are
// exhausted. It matches indigo's util.RobustHTTPClient, minus its otelhttp
// transport wrapper: cocoon installs no tracer provider or propagator, so
// that wrapper was a no-op.
func Robust() *http.Client {
	logger := leveledSlog{inner: slog.Default().With("subsystem", "RobustHTTPClient")}
	retryClient := retryablehttp.NewClient()
	retryClient.HTTPClient.Transport = cleanhttp.DefaultPooledTransport()
	retryClient.RetryMax = 3
	retryClient.RetryWaitMin = 1 * time.Second
	retryClient.RetryWaitMax = 10 * time.Second
	retryClient.Logger = retryablehttp.LeveledLogger(logger)
	retryClient.CheckRetry = RetryPolicy
	client := retryClient.StandardClient()
	client.Timeout = 30 * time.Second
	return client
}

// RetryPolicy is retryablehttp's default policy, except that a 429 is
// returned to the caller instead of retried.
func RetryPolicy(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if err == nil && resp.StatusCode == http.StatusTooManyRequests {
		return false, nil
	}
	return retryablehttp.DefaultRetryPolicy(ctx, resp, err)
}

// leveledSlog logs retryablehttp errors at warn, since a logged error is
// usually followed by a retry.
type leveledSlog struct {
	inner *slog.Logger
}

func (l leveledSlog) Error(msg string, keysAndValues ...any) { l.inner.Warn(msg, keysAndValues...) }
func (l leveledSlog) Warn(msg string, keysAndValues ...any)  { l.inner.Warn(msg, keysAndValues...) }
func (l leveledSlog) Info(msg string, keysAndValues ...any)  { l.inner.Info(msg, keysAndValues...) }
func (l leveledSlog) Debug(msg string, keysAndValues ...any) { l.inner.Debug(msg, keysAndValues...) }
