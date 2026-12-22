package server

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/models"
)

// An out-of-range codeCount used to size make() directly: a huge one is a
// fatal out-of-memory that kills the process (recover cannot catch it), and
// must be refused before any allocation or insert. A negative one was a
// makeslice panic; it makes no codes, as in the reference. The handler cases stay small enough that a missing check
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
		`{"codeCount":1001,"useCount":1}`,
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

	for body, want := range map[string]string{
		`{"codeCount":-1,"useCount":1}`:                                       `{"codes":[{"account":"admin","codes":[]}]}`,
		`{"codeCount":0,"useCount":1,"forAccounts":["did:plc:a"]}`:            `{"codes":[{"account":"did:plc:a","codes":[]}]}`,
		`{"codeCount":1,"useCount":1,"forAccounts":[]}`:                       `{"codes":[]}`,
		`{"codeCount":-1,"useCount":1,"forAccounts":["did:plc:a","did:b:b"]}`: `{"codes":[{"account":"did:plc:a","codes":[]},{"account":"did:b:b","codes":[]}]}`,
	} {
		t.Run("makes none for "+body, func(t *testing.T) {
			before := countCodes(t)
			if code, raw := post(t, body); code != 200 || strings.TrimSpace(raw) != want {
				t.Errorf("%d %s, want %s", code, raw, want)
			}
			if after := countCodes(t); after != before {
				t.Errorf("%d codes made", after-before)
			}
		})
	}
}

// TestInviteCodeWithoutUses: as in the reference, a code can be made with no
// uses, or fewer. It is listed as such and can't be used.
func TestInviteCodeWithoutUses(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		w := newSignupWorld(t, signupDBs(t, backend)(), "new")
		defer w.stopRelay()
		w.s.config.RequireInvite = true
		for _, uses := range []int{0, -5} {
			var made struct {
				Code  string
				Codes []struct{ Codes []string }
			}
			_, one := w.admin("com.atproto.server.createInviteCode", map[string]any{"useCount": uses})
			if err := json.Unmarshal([]byte(one), &made); err != nil || made.Code == "" {
				t.Fatalf("createInviteCode: %s", one)
			}
			_, many := w.admin("com.atproto.server.createInviteCodes", map[string]any{"codeCount": 1, "useCount": uses})
			if err := json.Unmarshal([]byte(many), &made); err != nil || len(made.Codes) != 1 || len(made.Codes[0].Codes) != 1 {
				t.Fatalf("createInviteCodes: %s", many)
			}
			for _, code := range []string{made.Code, made.Codes[0].Codes[0]} {
				if _, failure := w.signUp(t.Context(), map[string]any{"inviteCode": code}); failure != signupInviteTaken {
					t.Errorf("signing up with %d uses: %q", uses, failure)
				}
				if _, list := w.admin("com.atproto.admin.getInviteCodes", nil); !strings.Contains(list, fmt.Sprintf(`{"code":"%s","available":%d,"disabled":false,`, code, uses)) {
					t.Errorf("with %d uses, %s is listed as %s", uses, code, list)
				}
			}
		}
	})
}

func TestValidateInviteCodesRequestHugeCount(t *testing.T) {
	for _, tc := range []struct{ codeCount, accounts int }{
		// An int may have 32 bits.
		{min(4398046511104, math.MaxInt), 1}, // the fatal out-of-memory from the report
		{min(1<<62, math.MaxInt), 1},
		{1, min(1<<62, math.MaxInt)},
		{min(1<<31, math.MaxInt), min(1<<31, math.MaxInt)}, // product overflows int32 and would wrap in a naive check
	} {
		if msg := validateInviteCodesRequest(tc.codeCount, tc.accounts); msg == "" {
			t.Errorf("accepted codeCount=%d accounts=%d", tc.codeCount, tc.accounts)
		}
	}
	if msg := validateInviteCodesRequest(maxInviteCodesPerRequest, 1); msg != "" {
		t.Errorf("refused the cap: %s", msg)
	}
}
