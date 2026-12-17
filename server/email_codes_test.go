package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// emailCodeUse is an endpoint that takes a mailed code.
type emailCodeUse struct {
	name   string
	kind   string
	nsid   string
	body   func(acct *testAccount, code string) string
	call   func(*Server) echo.HandlerFunc
	signed bool // needs a session
}

var emailCodeUses = []emailCodeUse{
	{"confirm the address", "email_verification", "com.atproto.server.confirmEmail", func(a *testAccount, code string) string {
		return fmt.Sprintf(`{"email":%q,"token":%q}`, a.Email, code)
	}, func(s *Server) echo.HandlerFunc { return s.handleServerConfirmEmail }, true},
	{"change the address", "email_update", "com.atproto.server.updateEmail", func(_ *testAccount, code string) string {
		return fmt.Sprintf(`{"email":"new@example.com","token":%q}`, code)
	}, func(s *Server) echo.HandlerFunc { return s.handleServerUpdateEmail }, true},
	{"reset the password", "password_reset", "com.atproto.server.resetPassword", func(_ *testAccount, code string) string {
		return fmt.Sprintf(`{"password":"new password","token":%q}`, code)
	}, func(s *Server) echo.HandlerFunc { return s.handleServerResetPassword }, false},
	{"delete the account", "account_delete", "com.atproto.server.deleteAccount", func(a *testAccount, code string) string {
		return fmt.Sprintf(`{"did":%q,"password":%q,"token":%q}`, a.Did, a.Password, code)
	}, func(s *Server) echo.HandlerFunc { return s.handleServerDeleteAccount }, false},
	{"sign a PLC operation", "plc_operation", "com.atproto.identity.signPlcOperation", func(_ *testAccount, code string) string {
		return fmt.Sprintf(`{"token":%q}`, code)
	}, func(s *Server) echo.HandlerFunc { return s.handleSignPlcOperation }, true},
}

func (u emailCodeUse) do(t *testing.T, s *Server, acct *testAccount, code string) *httptest.ResponseRecorder {
	t.Helper()
	c, rec := newRequestContext(http.MethodPost, "/xrpc/"+u.nsid, u.body(acct, code), nil)
	if u.signed {
		c.Set("repo", mustRepoActor(t, s, acct.Did))
	}
	if err := u.call(s)(c); err != nil {
		t.Fatal(err)
	}
	return rec
}

// TestMailedCodes: every endpoint that takes a mailed code takes it in lower
// case too, says whether a wrong one is wrong or too old, and takes it once.
func TestMailedCodes(t *testing.T) {
	for _, use := range emailCodeUses {
		t.Run(use.name, func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				typed  string
				left   time.Duration
				status int
				want   string
			}{
				{"wrong", "ZZZZZ-ZZZZZ", time.Minute, 400, `{"error":"InvalidToken","message":"Token is invalid"}`},
				{"empty", "", time.Minute, 400, ""},
				{"expired", updateEmailTestToken, -time.Minute, 400, `{"error":"ExpiredToken","message":"Token is expired"}`},
				{"wrong and expired", "ZZZZZ-ZZZZZ", -time.Minute, 400, `{"error":"InvalidToken","message":"Token is invalid"}`},
				{"lower case", strings.ToLower(updateEmailTestToken), time.Minute, 200, ""},
				{"as mailed", updateEmailTestToken, time.Minute, 200, ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					s := newTestServer(t)
					acct := s.createTestAccount(t, "alice.pds.test")
					s.setEmailConfirmed(t, acct.Did, use.kind != "email_verification")
					p := newPlcTestServer(t)
					s.attachPlcClient(t, p)
					p.log = identity.DidAuditLog{auditEntry(acct, "plc_operation")}
					if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", acct.Did).Updates(map[string]any{
						use.kind + "_code": updateEmailTestToken, use.kind + "_code_expires_at": time.Now().Add(tc.left).UTC(),
					}).Error; err != nil {
						t.Fatal(err)
					}
					rec := use.do(t, s, acct, tc.typed)
					if body := strings.TrimSpace(rec.Body.String()); rec.Code != tc.status || tc.want != "" && body != tc.want {
						t.Fatalf("answered %d %s, want %d %s", rec.Code, body, tc.status, tc.want)
					}
					if tc.status == 200 && use.kind != "account_delete" {
						if rec := use.do(t, s, acct, tc.typed); rec.Code != 400 {
							t.Errorf("the code worked twice: %d", rec.Code)
						}
					}
				})
			}
		})
	}
}

// TestMailedCodeLifetime: a code is good for as long as its mail says, which
// is as long as the reference's.
func TestMailedCodeLifetime(t *testing.T) {
	for _, tc := range []struct {
		kind string
		call func(*Server) echo.HandlerFunc
	}{
		{"email_verification", func(s *Server) echo.HandlerFunc { return s.handleServerRequestEmailConfirmation }},
		{"email_update", func(s *Server) echo.HandlerFunc { return s.handleServerRequestEmailUpdate }},
		{"account_delete", func(s *Server) echo.HandlerFunc { return s.handleServerRequestAccountDelete }},
		{"plc_operation", func(s *Server) echo.HandlerFunc { return s.handleIdentityRequestPlcOperationSignature }},
		{"password_reset", func(s *Server) echo.HandlerFunc { return s.handleServerRequestPasswordReset }},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			s := newTestServer(t)
			acct := s.createTestAccount(t, "alice.pds.test")
			s.setEmailConfirmed(t, acct.Did, true)
			call := func() *httptest.ResponseRecorder {
				c, rec := newRequestContext(http.MethodPost, "/", "", nil)
				c.Set("repo", mustRepoActor(t, s, acct.Did))
				if err := tc.call(s)(c); err != nil {
					t.Fatal(err)
				}
				return rec
			}
			if rec := call(); rec.Code != 200 {
				t.Fatalf("answered %d %s", rec.Code, rec.Body)
			}
			var row struct {
				Code      string
				ExpiresAt time.Time
			}
			if err := s.db.Raw(context.Background(), fmt.Sprintf("SELECT %[1]s_code AS code, %[1]s_code_expires_at AS expires_at FROM repos WHERE did = ?", tc.kind), nil, acct.Did).Scan(&row).Error; err != nil {
				t.Fatal(err)
			}
			if left := time.Until(row.ExpiresAt); left < 14*time.Minute || left > 15*time.Minute {
				t.Errorf("the code is valid for %v", left)
			}
			if len(row.Code) != 11 || row.Code[5] != '-' || strings.ToUpper(row.Code) != row.Code {
				t.Errorf("the code is %q", row.Code)
			}

			if err := s.db.Exec(context.Background(), "UPDATE repos SET email = '' WHERE did = ?", nil, acct.Did).Error; err != nil {
				t.Fatal(err)
			}
			if rec := call(); rec.Code != 400 || !strings.Contains(rec.Body.String(), "account does not have an email address") {
				t.Errorf("without an address: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// TestUnsentCodeIsAnError: someone whose mail could not be sent must not wait
// for it. The answer used to be 200 for an account deletion.
func TestUnsentCodeIsAnError(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	err := s.mailEmailCode(context.Background(), mustRepoActor(t, s, acct.Did), "account_delete", nil, func(string, string, string) error { return errors.New("no route") })
	if err == nil || !strings.Contains(err.Error(), "no route") {
		t.Fatalf("got %v", err)
	}
}

// TestCodeIsNotMailedToAFormerAddress: the account's address changed after the
// request read it.
func TestCodeIsNotMailedToAFormerAddress(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	before := mustRepoActor(t, s, acct.Did)
	if err := s.db.Exec(context.Background(), "UPDATE repos SET email = 'new@example.com' WHERE did = ?", nil, acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	err := s.mailEmailCode(context.Background(), before, "account_delete", nil, func(string, string, string) error {
		t.Error("mailed")
		return nil
	})
	if !errors.Is(err, errAccountChanged) || mustRepoActor(t, s, acct.Did).AccountDeleteCode != nil {
		t.Fatalf("got %v", err)
	}
}

// TestUpdateEmailAnswers: what the apps tell people comes from these.
func TestUpdateEmailAnswers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		confirmed bool
		factor    models.TwoFactorType
		body      string
		status    int
		want      string
	}{
		{"not an address", false, "", `{"email":"nobody"}`, 400, `{"error":"InvalidRequest","message":"This email address is not supported, please use a different email."}`},
		{"disposable", false, "", `{"email":"a@mailinator.com"}`, 400, `{"error":"InvalidRequest","message":"This email address is not supported, please use a different email."}`},
		{"confirmed, without a code", true, "", `{"email":"new@example.com"}`, 400, `{"error":"TokenRequired","message":"confirmation token required"}`},
		{"codes on, unconfirmed", false, "", `{"email":"SAME","emailAuthFactor":true}`, 400, `{"error":"InvalidRequest","message":"Please change and verify your email before enabling OTP"}`},
		{"codes on, other address", true, "", `{"email":"new@example.com","emailAuthFactor":true}`, 400, `{"error":"InvalidRequest","message":"Please change and verify your email before enabling OTP"}`},
		{"codes off, without a code", true, models.TwoFactorTypeEmail, `{"email":"SAME","emailAuthFactor":false}`, 400, `{"error":"TokenRequired","message":"confirmation token required"}`},
		{"codes off already", true, "", `{"email":"SAME","emailAuthFactor":false}`, 200, ""},
		{"null", true, "", `{"email":"SAME","emailAuthFactor":null}`, 400, ""},
		{"no address", false, "", `{}`, 400, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			acct := s.createTestAccount(t, "alice.pds.test")
			s.setEmailConfirmed(t, acct.Did, tc.confirmed)
			if tc.factor != "" {
				if err := s.db.Exec(context.Background(), "UPDATE repos SET two_factor_type = ? WHERE did = ?", nil, tc.factor, acct.Did).Error; err != nil {
					t.Fatal(err)
				}
			}
			status, body := callUpdateEmail(t, s, acct, strings.Replace(tc.body, "SAME", acct.Email, 1))
			if status != tc.status || tc.want != "" && strings.TrimSpace(body) != tc.want {
				t.Errorf("answered %d %s, want %d %s", status, body, tc.status, tc.want)
			}
			mailed := mustRepoActor(t, s, acct.Did).EmailUpdateCode != nil
			if want := tc.name == "codes off, without a code"; mailed != want {
				t.Errorf("a code was mailed: %v, want %v", mailed, want)
			}
		})
	}
}

// TestResetPasswordLength: a password that is too long is refused before the
// code is looked at, as in the reference, and an empty one, which is cocoon's
// own rule, after that. Either way the code still works.
func TestResetPasswordLength(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	if err := s.db.Exec(context.Background(), "UPDATE repos SET password_reset_code = ?, password_reset_code_expires_at = ? WHERE did = ?", nil, updateEmailTestToken, time.Now().Add(time.Minute).UTC(), acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		password, code string
		status         int
	}{
		{strings.Repeat("a", 257), "ZZZZZ-ZZZZZ", 400},
		{strings.Repeat("a", 257), updateEmailTestToken, 400},
		{"", "ZZZZZ-ZZZZZ", 400},
		{"", updateEmailTestToken, 400},
		{strings.Repeat("a", 256), updateEmailTestToken, 200},
	} {
		want := `"Invalid password length."`
		if tc.password == "" && tc.code != updateEmailTestToken {
			want = `"Token is invalid"`
		}
		c, rec := newRequestContext(http.MethodPost, "/", fmt.Sprintf(`{"password":%q,"token":%q}`, tc.password, tc.code), nil)
		if err := s.handleServerResetPassword(c); err != nil {
			t.Fatal(err)
		}
		if rec.Code != tc.status || tc.status == 400 && !strings.Contains(rec.Body.String(), want) {
			t.Errorf("a password of %d: %d %s", len(tc.password), rec.Code, rec.Body)
		}
	}
}
