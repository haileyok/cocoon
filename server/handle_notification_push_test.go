package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The service that push notifications come from is named in the body. The
// request, and a token for that service, used to go to the AppView instead.
func TestPushRegistration(t *testing.T) {
	docs := map[string]map[string]string{
		"did:web:notif.test":     {"#bsky_notif": "BskyNotificationService https://203.0.113.11"},
		"did:web:other.test":     {"#bsky_notif": "SomethingElse https://203.0.113.11"},
		"did:web:incapable.test": {"#atproto_labeler": "https://203.0.113.11"},
	}
	body := func(did string) string {
		return `{"appId":"app","token":"t","platform":"ios","serviceDid":"` + did + `","extra":1}`
	}
	invalid := func(message string) string { return `{"error":"InvalidRequest","message":"` + message + `"}` }
	for _, method := range []string{"app.bsky.notification.registerPush", "app.bsky.notification.unregisterPush"} {
		t.Run(method, func(t *testing.T) {
			s, account, auth, up := newUpstreamServer(t, docs, answerJSON(`{"ignored":true}`))
			for _, tc := range []struct {
				body, wantBody, host string
				status               int
			}{
				{body("did:web:notif.test"), "", "203.0.113.11", 200},
				{body("did:web:appview.test"), "", "203.0.113.10", 200},
				{body("did:web:other.test"), invalid("invalid notification service details in did document: did:web:other.test"), "", 400},
				{body("did:web:incapable.test"), invalid("invalid notification service details in did document: did:web:incapable.test"), "", 400},
				{body("nope"), "", "", 400},
				{`{}`, "", "", 400},
				{``, "", "", 400},
			} {
				// The header says nothing about where these go.
				auth["atproto-proxy"] = "did:web:incapable.test#atproto_labeler"
				w := serve(s, "POST", "/xrpc/"+method, tc.body, auth)
				calls := up.take()
				if w.Code != tc.status || (tc.wantBody != "" || tc.status == 200) && strings.TrimSpace(w.Body.String()) != tc.wantBody {
					t.Errorf("%s: %d %s", tc.body, w.Code, w.Body)
				}
				if tc.host == "" {
					if len(calls) != 0 {
						t.Errorf("%s: upstream saw %+v", tc.body, calls)
					}
					continue
				}
				did := "did:web:notif.test"
				if tc.host == "203.0.113.10" {
					did = "did:web:appview.test"
				}
				if len(calls) != 1 || calls[0].host != tc.host || calls[0].path != "/xrpc/"+method || calls[0].body != tc.body ||
					calls[0].aud != did || calls[0].lxm != method || calls[0].header.Get("Content-Type") != "application/json" {
					t.Errorf("%s: upstream saw %+v", tc.body, calls)
				}
			}

			// An OAuth client needs a grant for the service in the body.
			for scope, want := range map[string]int{
				"rpc:" + method + "?aud=" + url.QueryEscape("did:web:notif.test#bsky_notif"):     200,
				"rpc:" + method + "?aud=" + url.QueryEscape("did:web:appview.test#bsky_appview"): 403,
			} {
				if err := s.db.Exec(context.Background(), "DELETE FROM oauth_tokens", nil).Error; err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequest("POST", "/xrpc/"+method, strings.NewReader(body("did:web:notif.test")))
				r.Header.Set("Content-Type", "application/json")
				setProxyTestOAuth(t, s, r, account.Did, scope)
				w := httptest.NewRecorder()
				s.echo.ServeHTTP(w, r)
				if calls := up.take(); w.Code != want || len(calls) != map[int]int{200: 1}[want] {
					t.Errorf("scope %s: %d %s, upstream saw %+v", scope, w.Code, w.Body, calls)
				}
			}
			if w := serve(s, "POST", "/xrpc/"+method, body("did:web:notif.test"), nil); w.Code != 401 || len(up.take()) != 0 {
				t.Errorf("without a session: %d %s", w.Code, w.Body)
			}

			s.config.FallbackProxy = ""
			delete(auth, "atproto-proxy")
			w := serve(s, "POST", "/xrpc/"+method, body("did:web:notif.test"), auth)
			if w.Code != 400 || strings.TrimSpace(w.Body.String()) != invalid("No service configured for "+method) {
				t.Errorf("without an AppView: %d %s", w.Code, w.Body)
			}
		})
	}
}

// The request carries a token that acts as the user.
func TestPushRegistrationNeedsHTTPS(t *testing.T) {
	s, _, auth, _ := newUpstreamServer(t, map[string]map[string]string{
		"did:web:plain.test": {"#bsky_notif": "BskyNotificationService http://203.0.113.11"},
	}, answerJSON(`{}`))
	s.proxyHTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("sent %s with %q", r.URL, r.Header.Get("Authorization"))
		return nil, errors.New("refused")
	})}
	w := serve(s, "POST", "/xrpc/app.bsky.notification.registerPush",
		`{"appId":"app","token":"t","platform":"ios","serviceDid":"did:web:plain.test"}`, auth)
	if w.Code != 502 || !strings.Contains(w.Body.String(), `"UpstreamFailure"`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestPushRegistrationUpstreamError(t *testing.T) {
	s, _, auth, _ := newUpstreamServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		io.WriteString(w, "<html>")
	})
	w := serve(s, "POST", "/xrpc/app.bsky.notification.registerPush", `{"appId":"a","token":"t","platform":"ios","serviceDid":"did:web:appview.test"}`, auth)
	if want := `{"error":"UpstreamFailure","message":"Upstream Failure"}`; w.Code != 502 || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
