package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/identity"
)

func TestDescribeRepoHandleResolutionLoggingAndStatus(t *testing.T) {
	dnsBroken := &net.DNSError{Err: "server misbehaving", Name: "_atproto.alice.custom.com."}

	cases := []struct {
		name           string
		txtRecs        func(did string) []string
		txtErr         error
		webStatus      int
		wantCorrect    bool
		wantLogLevel   string
		wantNoLogLevel string
	}{
		{
			name: "matching DID sets handleIsCorrect true without error logs",
			txtRecs: func(did string) []string {
				return []string{"did=" + did}
			},
			webStatus:      http.StatusNotFound,
			wantCorrect:    true,
			wantNoLogLevel: "level=ERROR",
		},
		{
			name: "wrong DID sets handleIsCorrect false without error logs",
			txtRecs: func(string) []string {
				return []string{"did=did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}
			},
			webStatus:      http.StatusNotFound,
			wantCorrect:    false,
			wantNoLogLevel: "level=ERROR",
		},
		{
			name:           "definitive miss sets handleIsCorrect false and logs at debug",
			webStatus:      http.StatusNotFound,
			wantCorrect:    false,
			wantLogLevel:   "level=DEBUG",
			wantNoLogLevel: "level=ERROR",
		},
		{
			name:           "transient DNS error sets handleIsCorrect false and logs at error",
			txtErr:         dnsBroken,
			webStatus:      http.StatusNotFound,
			wantCorrect:    false,
			wantLogLevel:   "level=ERROR",
			wantNoLogLevel: "level=DEBUG",
		},
		{
			name:           "transient HTTP 503 sets handleIsCorrect false and logs at error",
			webStatus:      http.StatusServiceUnavailable,
			wantCorrect:    false,
			wantLogLevel:   "level=ERROR",
			wantNoLogLevel: "level=DEBUG",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			var logBuf bytes.Buffer
			s.logger = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

			acct := s.createTestAccount(t, "alice.custom.com")
			cache := identity.NewMemCache(10)
			if err := cache.PutDoc(acct.Did, &identity.DidDoc{
				Id:          acct.Did,
				AlsoKnownAs: []string{"at://alice.custom.com"},
			}); err != nil {
				t.Fatal(err)
			}
			s.passport = identity.NewPassport(
				&http.Client{Transport: handleUpdateRoundTripper(func(r *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: tc.webStatus,
						Body:       io.NopCloser(strings.NewReader("")),
						Header:     make(http.Header),
					}, nil
				})},
				cache,
				identity.WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
					if tc.txtRecs != nil {
						return tc.txtRecs(acct.Did), tc.txtErr
					}
					return nil, tc.txtErr
				}),
			)

			e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.repo.describeRepo?repo="+acct.Did, "", nil)
			if err := s.handleDescribeRepo(e); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("got %d %q, want 200", rec.Code, rec.Body.String())
			}
			var resp ComAtprotoRepoDescribeRepoResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.HandleIsCorrect != tc.wantCorrect {
				t.Fatalf("handleIsCorrect = %v, want %v", resp.HandleIsCorrect, tc.wantCorrect)
			}
			logs := logBuf.String()
			if tc.wantLogLevel == "" {
				if logs != "" {
					t.Fatalf("logs = %q, want empty", logs)
				}
			} else if !strings.Contains(logs, tc.wantLogLevel) || !strings.Contains(logs, "handle=alice.custom.com") {
				t.Fatalf("logs = %q, want %s and handle=alice.custom.com", logs, tc.wantLogLevel)
			}
			if tc.wantNoLogLevel != "" && strings.Contains(logs, tc.wantNoLogLevel) {
				t.Fatalf("logs = %q, did not want %s", logs, tc.wantNoLogLevel)
			}
		})
	}
}
