package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// A client that didn't register the refresh_token grant gets no refresh token,
// as from the reference. Several such sessions can exist at once.
func TestTokenWithoutRefreshGrant(t *testing.T) {
	s, account := endpointTestServer(t)
	for _, code := range []string{"code-1", "code-2"} {
		auth, form := authorizationCodeFixture(t, s, account)
		auth.RequestId, auth.Code = code, &code
		form.Set("code", code)
		auth.ClientAuth = confidentialClientFixture(t, s, form, []string{"authorization_code"})
		auth.ClientId = form.Get("client_id")
		if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, form))
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 || body["access_token"] == "" {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		if token, ok := body["refresh_token"]; ok {
			t.Errorf("got refresh_token %v", token)
		}
	}
}
