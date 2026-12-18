package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
)

// TestLongPasswords sets passwords longer than the 72 bytes bcrypt reads, and
// uses them everywhere a password is asked for. Each must be accepted whole,
// and refused when only its first 72 bytes are right.
func TestLongPasswords(t *testing.T) {
	for _, n := range []int{72, 73, 200, 256} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s, acct := recoveryServer(t)
			s.evtman = s.newTestEvtman(t)
			right := strings.Repeat("p", n)
			code := requestRecoveryCode(t, s, acct)
			body, _ := json.Marshal(map[string]string{"token": code, "password": right})
			if w := recoveryRequest(s, http.MethodPost, "/xrpc/com.atproto.server.resetPassword", string(body)); w.Code != 200 {
				t.Fatalf("resetPassword with %d characters: %d %s", n, w.Code, w.Body)
			}

			wrong := map[string]string{
				"one more character":           right + "p",
				"its last character changed":   right[:n-1] + "q",
				"its 72 bytes, then something": right[:72] + "something",
			}
			signin := func(pw string) int {
				return createSessionWith(t, s, &testAccount{Handle: acct.Handle, Password: pw}, nil).Code
			}
			page := func(pw string) string {
				return signinPost(s, url.Values{"username": {acct.Handle}, "password": {pw}}).Header().Get("Location")
			}
			repo := mustRepoActor(t, s, acct.Did)
			twoFactor := func(pw string) string {
				msg, err := s.authorizeTwoFactorChange(t.Context(), "", repo, nil, pw, "")
				if err != nil {
					t.Fatal(err)
				}
				return msg
			}
			const token = "ABCDE-FGHIJ"
			if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", acct.Did).Updates(map[string]any{
				"account_delete_code": token, "account_delete_code_expires_at": time.Now().Add(time.Hour),
			}).Error; err != nil {
				t.Fatal(err)
			}
			deletion := func(pw string) int {
				body, _ := json.Marshal(map[string]string{"did": acct.Did, "password": pw, "token": token})
				c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.deleteAccount", string(body), nil)
				if err := s.handleServerDeleteAccount(c); err != nil {
					c.Error(err)
				}
				return rec.Code
			}

			for name, pw := range wrong {
				if code := signin(pw); code != 401 {
					t.Errorf("createSession with %s: %d, want 401", name, code)
				}
				if to := page(pw); !strings.HasPrefix(to, "/account/signin") {
					t.Errorf("the sign-in page with %s leads to %q", name, to)
				}
				if msg := twoFactor(pw); msg == "" {
					t.Errorf("a second factor can be changed with %s", name)
				}
				if code := deletion(pw); code != 401 {
					t.Errorf("deleteAccount with %s: %d, want 401", name, code)
				}
			}
			if code := signin(right); code != 200 {
				t.Errorf("createSession with the password: %d", code)
			}
			if to := page(right); to == "" || strings.HasPrefix(to, "/account/signin") {
				t.Errorf("the sign-in page with the password leads to %q", to)
			}
			if msg := twoFactor(right); msg != "" {
				t.Errorf("changing a second factor with the password: %s", msg)
			}
			if code := deletion(right); code != 200 {
				t.Errorf("deleteAccount with the password: %d", code)
			}
		})
	}

	t.Run("257", func(t *testing.T) {
		s, acct := recoveryServer(t)
		code := requestRecoveryCode(t, s, acct)
		body, _ := json.Marshal(map[string]string{"token": code, "password": strings.Repeat("p", 257)})
		w := recoveryRequest(s, http.MethodPost, "/xrpc/com.atproto.server.resetPassword", string(body))
		if want := `{"error":"InvalidRequest","message":"Invalid password length."}`; w.Code != 400 || strings.TrimSpace(w.Body.String()) != want {
			t.Errorf("resetPassword with 257 characters: %d %s, want 400 %s", w.Code, w.Body, want)
		}
		if got := createSessionWith(t, s, acct, nil).Code; got != 200 {
			t.Errorf("the old password no longer signs in: %d", got)
		}
	})
}
