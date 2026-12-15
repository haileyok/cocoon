package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/logging"
	"github.com/haileyok/cocoon/internal/logging/logtest"
	"github.com/labstack/echo/v4"
)

func jsonRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	return logtest.Records(t, buf)
}

func TestRequestLoggerMessageIsNeverEmpty(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler echo.HandlerFunc
		want    string
	}{
		{"ok", func(c echo.Context) error { return c.NoContent(200) }, "Incoming request"},
		{"standard 5xx", func(c echo.Context) error { return c.NoContent(502) }, "Bad Gateway"},
		// A proxied upstream can answer with codes Go has no text for.
		{"nonstandard 5xx", func(c echo.Context) error { return c.NoContent(520) }, "HTTP 520"},
		{"nonstandard 4xx", func(c echo.Context) error { return c.NoContent(499) }, "HTTP 499"},
		{"HTTPError", func(c echo.Context) error { return echo.NewHTTPError(400, "account not found") }, "account not found"},
		{"empty HTTPError", func(c echo.Context) error { return echo.NewHTTPError(500, "") }, "request failed"},
		{"plain error", func(c echo.Context) error { return errors.New("boom") }, "Internal Server Error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			e := echo.New()
			e.Pre(newRequestLogger(logging.New(&buf, slog.LevelInfo)))
			e.GET("/x", tc.handler)
			e.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil))

			recs := jsonRecords(t, &buf)
			if len(recs) != 1 {
				t.Fatalf("got %d records, want 1:\n%s", len(recs), buf.String())
			}
			if recs[0]["msg"] != tc.want {
				t.Errorf("msg = %q, want %q", recs[0]["msg"], tc.want)
			}
		})
	}
}

func TestEchoLoggerWritesSlogRecords(t *testing.T) {
	var buf bytes.Buffer
	e := echo.New()
	e.Logger = newEchoLogger(logging.New(&buf, slog.LevelDebug), e.Logger)

	e.Logger.Error("could not write response")
	e.Logger.Errorf("route %s", "/x")
	// echo's logger is at ERROR, so echo's own "response already committed"
	// warnings stay as quiet as they were.
	e.Logger.Warn("response already committed")
	// Print is unlevelled in echo's logger and always written.
	e.Logger.Print("printed")

	recs := jsonRecords(t, &buf)
	if len(recs) != 3 {
		t.Fatalf("got %d records, want 3:\n%s", len(recs), buf.String())
	}
	if recs[0]["msg"] != "could not write response" || recs[0]["level"] != "ERROR" || recs[0]["component"] != "echo" {
		t.Errorf("unexpected record: %v", recs[0])
	}
	if src, _ := recs[0]["source"].(string); !strings.HasPrefix(src, "server/logging_test.go:") {
		t.Errorf("source = %q, want the caller", src)
	}
	if recs[1]["msg"] != "route /x" || recs[2]["msg"] != "printed" || recs[2]["level"] != "INFO" {
		t.Errorf("unexpected records: %v", recs[1:])
	}
}

// A request without a usable atproto-proxy target is the client's mistake:
// it gets a 400 and no error-level log, as in the reference PDS.
func TestProxyBadTargetIsClientError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header string
	}{
		{"missing header", ""},
		{"no service id", "did:web:appview.test"},
		{"bad did", "notadid#bsky_appview"},
		{"service not in doc", "did:web:appview.test#nope"},
	} {
		for _, getFeed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/getFeed=%t", tc.name, getFeed), func(t *testing.T) {
				s := newTestServer(t)
				var buf bytes.Buffer
				s.logger = logging.New(&buf, slog.LevelDebug)
				cache := identity.NewMemCache(10)
				if err := cache.PutDoc("did:web:appview.test", &identity.DidDoc{
					Id: "did:web:appview.test", Service: []identity.DidDocService{{Id: "#bsky_appview", ServiceEndpoint: "https://appview.test"}},
				}); err != nil {
					t.Fatal(err)
				}
				s.passport = identity.NewPassport(nil, cache)

				headers := map[string]string{}
				if tc.header != "" {
					headers["atproto-proxy"] = tc.header
				}
				method := "app.bsky.feed.getTimeline"
				if getFeed {
					method = "app.bsky.feed.getFeed"
				}
				e, rec := newRequestContext("GET", "/xrpc/"+method+"?feed=at://did:web:owner.test/app.bsky.feed.generator/x", "", headers)
				e.Set("credentialKind", credentialLegacyAccess)
				var err error
				if getFeed {
					err = s.handleProxyBskyFeedGetFeed(e)
				} else {
					err = s.handleProxy(e)
				}
				if err != nil {
					t.Fatalf("handler error: %v", err)
				}
				if rec.Code != http.StatusBadRequest {
					t.Errorf("status = %d, want 400: %s", rec.Code, rec.Body.String())
				}
				var body map[string]string
				_ = json.Unmarshal(rec.Body.Bytes(), &body)
				if body["error"] != "InvalidRequest" || body["message"] == "" {
					t.Errorf("body = %s", rec.Body.String())
				}
				for _, r := range jsonRecords(t, &buf) {
					if r["level"] == "ERROR" {
						t.Errorf("client mistake logged as error: %v", r)
					}
				}
			})
		}
	}
}

// New must route gorm through the server's logger: JSON records, no bound
// values, no "record not found" noise.
func TestNewLogsSQLAsJSON(t *testing.T) {
	var buf bytes.Buffer
	s := newServerFromArgsWithLogger(t, "dev", logging.New(&buf, slog.LevelInfo))
	buf.Reset()

	var repo struct{ Did string }
	_ = s.db.Raw(t.Context(), "SELECT did FROM repos WHERE did = ?", nil, "did:plc:notfound").Scan(&repo)
	if err := s.db.Client().Table("repos").Where("did = ?", "did:plc:notfound").Take(&repo).Error; err == nil {
		t.Fatal("expected record not found")
	}
	if buf.Len() != 0 {
		t.Fatalf("successful and not-found queries were logged at info: %s", buf.String())
	}

	_ = s.db.Exec(t.Context(), "UPDATE missing_table SET did = ?", nil, "did:plc:secretvalue")
	recs := jsonRecords(t, &buf)
	if len(recs) != 1 || recs[0]["component"] != "gorm" || recs[0]["level"] != "ERROR" {
		t.Fatalf("unexpected records:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "secretvalue") {
		t.Errorf("bound value leaked into the log: %s", buf.String())
	}
}
