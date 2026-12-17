package oautherr

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
)

func TestRespond(t *testing.T) {
	secret := errors.New("db.internal resolves to 10.0.0.1")
	for _, tc := range []struct {
		name            string
		err             error
		status          int
		body            string
		wwwAuthenticate string
	}{
		{"default status", New(InvalidClient, "nope", secret), 400, `{"error":"invalid_client","error_description":"nope"}`, ""},
		{"wrapped", fmt.Errorf("context: %w", New(InvalidClient, "nope", secret)), 400, `{"error":"invalid_client","error_description":"nope"}`, ""},
		{"status and header", &Error{Code: InvalidDpopProof, Description: "DPoP proof required", Status: 401, WWWAuthenticate: `DPoP algs="ES256"`}, 401, `{"error":"invalid_dpop_proof","error_description":"DPoP proof required"}`, `DPoP algs="ES256"`},
		{"anything else", secret, 500, `{"error":"server_error","error_description":"Server error"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			if err := Respond(echo.New().NewContext(httptest.NewRequest("POST", "/", nil), rec), tc.err); err != nil {
				t.Fatal(err)
			}
			if body := strings.TrimSpace(rec.Body.String()); rec.Code != tc.status || body != tc.body {
				t.Errorf("got %d %s, want %d %s", rec.Code, body, tc.status, tc.body)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != tc.wwwAuthenticate {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tc.wwwAuthenticate)
			}
		})
	}
	if err := New(InvalidClient, "nope", secret); !errors.Is(err, secret) || !strings.Contains(err.Error(), "10.0.0.1") {
		t.Errorf("the cause must stay reachable for logs, got %v", err)
	}
}
