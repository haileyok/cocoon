package server

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/oauth/provider"
)

func TestVerifyPKCE(t *testing.T) {
	verifier := strings.Repeat("a", 43)
	s256Challenge := func(v string) string {
		sum := sha256.Sum256([]byte(v))
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}

	tests := []struct {
		name      string
		challenge string
		method    string
		verifier  string
		wantErr   bool
	}{
		// plain (or no method) is refused even when the verifier matches: with
		// plain, the challenge is the verifier.
		{"plain match", "a-shared-secret-verifier", "plain", "a-shared-secret-verifier", true},
		{"empty method match", "a-shared-secret-verifier", "", "a-shared-secret-verifier", true},
		{"plain mismatch", "challenge-value", "plain", "different-value", true},
		{"s256 match", s256Challenge(verifier), "S256", verifier, false},
		{"s256 mismatch", s256Challenge(verifier), "S256", "wrong-verifier", true},
		{"unsupported method", "x", "S512", "y", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := verifyPKCE(tt.challenge, tt.method, tt.verifier)
			if (err != nil) != tt.wantErr {
				t.Fatalf("verifyPKCE(%q, %q, %q) err = %v, wantErr = %v", tt.challenge, tt.method, tt.verifier, err, tt.wantErr)
			}
		})
	}
}

// The authorization endpoint refuses plain PKCE without PAR too, before
// storing anything: PAR already did, but a request could skip it.
func TestAuthorizeWithoutParRejectsPlainPkce(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	for _, method := range []string{"plain", "S512"} {
		q := url.Values{
			"client_id": {"http://localhost"}, "response_type": {"code"}, "code_challenge": {strings.Repeat("a", 43)},
			"code_challenge_method": {method}, "state": {"st"}, "redirect_uri": {"http://127.0.0.1/"}, "scope": {"atproto"},
		}
		c, rec := newRequestContext(http.MethodGet, "/oauth/authorize?"+q.Encode(), "", nil)
		func() {
			defer func() { _ = recover() }() // no session middleware here: a request let through panics later
			_ = s.handleOauthAuthorizeGet(c)
		}()
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", method, rec.Code)
		}
	}
	var n int64
	if err := s.db.Client().Model(&provider.OauthAuthorizationRequest{}).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d authorization requests stored", n)
	}
}
