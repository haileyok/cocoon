package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/models"
)

// An out-of-range codeCount used to size make() directly: a huge one is a
// fatal out-of-memory that kills the process (recover cannot catch it), a
// negative one a makeslice panic. Each must be refused before any allocation
// or insert. The handler cases stay small enough that a missing check
// panics or over-inserts instead of exhausting memory; the huge value is
// checked against validateInviteCodesRequest alone, so it is never allocated.
func TestCreateInviteCodesBounds(t *testing.T) {
	s := newTestServer(t)

	accounts := func(n int) string {
		dids := make([]string, n)
		for i := range dids {
			dids[i] = fmt.Sprintf("%q", fmt.Sprintf("did:plc:%024d", i))
		}
		return "[" + strings.Join(dids, ",") + "]"
	}

	post := func(t *testing.T, body string) (code int, raw string) {
		t.Helper()
		c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.createInviteCodes", body, nil)
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("handler panicked: %v", r)
			}
		}()
		if err := s.handleCreateInviteCodes(c); err != nil {
			t.Fatalf("handler error: %v", err)
		}
		return rec.Code, rec.Body.String()
	}

	countCodes := func(t *testing.T) int64 {
		t.Helper()
		var n int64
		if err := s.db.Client().Model(&models.InviteCode{}).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}

	for _, body := range []string{
		`{"codeCount":-1,"useCount":1}`,
		`{"codeCount":0,"useCount":1}`,
		`{"codeCount":1001,"useCount":1}`,
		`{"codeCount":1,"useCount":-5}`,
		`{"codeCount":1,"useCount":1,"forAccounts":[]}`,
		`{"codeCount":1,"useCount":1,"forAccounts":` + accounts(1001) + `}`,
		`{"codeCount":2,"useCount":1,"forAccounts":` + accounts(501) + `}`,
	} {
		t.Run("rejects "+body[:min(len(body), 60)], func(t *testing.T) {
			before := countCodes(t)
			code, raw := post(t, body)
			if code != http.StatusBadRequest || !strings.Contains(raw, `"InvalidRequest"`) {
				t.Fatalf("want 400 InvalidRequest, got %d: %.120s", code, raw)
			}
			if after := countCodes(t); after != before {
				t.Fatalf("refused request still created %d codes", after-before)
			}
		})
	}

	t.Run("accepts the cap", func(t *testing.T) {
		code, raw := post(t, `{"codeCount":2,"useCount":1,"forAccounts":`+accounts(500)+`}`)
		if code != http.StatusOK {
			t.Fatalf("want 200, got %d: %s", code, raw)
		}
		var out ComAtprotoServerCreateInviteCodesResponse
		if err := json.Unmarshal([]byte(raw), &out); err != nil || len(out.Codes) != 500 || len(out.Codes[0].Codes) != 2 {
			t.Fatalf("unexpected response (%v): %.200s", err, raw)
		}
	})

	t.Run("createInviteCode rejects a non-positive useCount", func(t *testing.T) {
		before := countCodes(t)
		c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.createInviteCode", `{"useCount":-1}`, nil)
		if err := s.handleCreateInviteCode(c); err != nil || rec.Code != http.StatusBadRequest {
			t.Fatalf("want 400, got %d %v: %s", rec.Code, err, rec.Body.String())
		}
		if countCodes(t) != before {
			t.Fatal("refused request created a code")
		}
	})
}

func TestValidateInviteCodesRequestHugeCount(t *testing.T) {
	for _, tc := range []struct{ codeCount, useCount, accounts int }{
		{4398046511104, 1, 1}, // the fatal out-of-memory from the report
		{1 << 62, 1, 1},
		{1, 1, 1 << 62},
		{1 << 31, 1, 1 << 31}, // product overflows int32 and would wrap in a naive check
	} {
		if msg := validateInviteCodesRequest(tc.codeCount, tc.useCount, tc.accounts); msg == "" {
			t.Errorf("accepted codeCount=%d accounts=%d", tc.codeCount, tc.accounts)
		}
	}
	if msg := validateInviteCodesRequest(maxInviteCodesPerRequest, 1, 1); msg != "" {
		t.Errorf("refused the cap: %s", msg)
	}
}
