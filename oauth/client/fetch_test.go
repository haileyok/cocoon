package client

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/oauth/oautherr"
)

// handlerTransport answers requests with h, without a network, so that a client
// can have a public https URL in tests.
type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, r)
	resp := rec.Result()
	resp.Request = r
	return resp, nil
}

const testClientID = "https://app.oauth-client.dev/client-metadata.json"

const publicClient = `{"client_id":"` + testClientID + `","redirect_uris":["https://app.oauth-client.dev/cb"],
	"scope":"atproto","response_types":["code"],"grant_types":["authorization_code"],"application_type":"web",
	"token_endpoint_auth_method":"none","dpop_bound_access_tokens":true}`

const confidentialClient = `{"client_id":"` + testClientID + `","redirect_uris":["https://app.oauth-client.dev/cb"],
	"scope":"atproto","response_types":["code"],"grant_types":["authorization_code"],"application_type":"web",
	"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"ES256",
	"jwks_uri":"https://app.oauth-client.dev/jwks.json","dpop_bound_access_tokens":true}`

const oneKey = `{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}`

// document is one response of a client's site.
type document struct {
	contentType, body string
	header            http.Header
	status            int
}

// testManager looks clients up on a site with the given documents, by path. It
// returns the paths that were requested.
func testManager(site map[string]document) (*Manager, *[]string) {
	var requests []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		d, ok := site[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		for k, v := range d.header {
			w.Header()[k] = v
		}
		w.Header()["Content-Type"] = []string{d.contentType}
		if d.contentType == "" {
			w.Header()["Content-Type"] = nil
		}
		if d.status != 0 {
			w.WriteHeader(d.status)
		}
		_, _ = w.Write([]byte(d.body))
	})
	return NewManager(ManagerArgs{Cli: &http.Client{Transport: handlerTransport{h}}}), &requests
}

func wantOAuthError(t *testing.T, err error, code, description string) {
	t.Helper()
	var oe *oautherr.Error
	if !errors.As(err, &oe) {
		t.Errorf("err = %v, want %s: %s", err, code, description)
	} else if oe.Code != code || oe.Description != description {
		t.Errorf("got  %s: %s\nwant %s: %s", oe.Code, oe.Description, code, description)
	}
}

const (
	noMetadata = `Unable to obtain client metadata for "` + testClientID + `": `
	noJwks     = `Unable to obtain jwks from "https://app.oauth-client.dev/jwks.json" for "` + testClientID + `": `
)

// An open redirect on a site must not let its attacker be that site: the
// document at the far end would be taken for the client's own.
func TestClientDocumentRedirectsAreRefused(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		redirect := document{status: status, header: http.Header{"Location": {"/elsewhere"}}}
		t.Run(http.StatusText(status), func(t *testing.T) {
			m, requests := testManager(map[string]document{
				"/client-metadata.json": redirect,
				"/elsewhere":            {contentType: "application/json", body: publicClient},
			})
			_, err := m.GetClient(t.Context(), testClientID)
			wantOAuthError(t, err, "invalid_client_metadata", noMetadata+"unexpected redirect")
			if got := strings.Join(*requests, " "); got != "/client-metadata.json" {
				t.Errorf("metadata: requested %s", got)
			}

			m, requests = testManager(map[string]document{
				"/client-metadata.json": {contentType: "application/json", body: confidentialClient},
				"/jwks.json":            redirect,
				"/elsewhere":            {contentType: "application/json", body: oneKey},
			})
			_, err = m.GetClient(t.Context(), testClientID)
			wantOAuthError(t, err, "invalid_client_metadata", noJwks+"unexpected redirect")
			if got := strings.Join(*requests, " "); got != "/client-metadata.json /jwks.json" {
				t.Errorf("jwks: requested %s", got)
			}
		})
	}
}

// The HTTP client is shared with code that has to follow redirects.
func TestNewManagerLeavesSharedClientAlone(t *testing.T) {
	shared := helpers.NewSafeFetchClient()
	before := shared.CheckRedirect
	NewManager(ManagerArgs{Cli: shared})
	if (before == nil) != (shared.CheckRedirect == nil) {
		t.Fatal("NewManager changed the shared client's redirect policy")
	}

	h := http.NewServeMux()
	h.Handle("/from", http.RedirectHandler("/to", http.StatusFound))
	h.HandleFunc("/to", func(w http.ResponseWriter, r *http.Request) {})
	cli := &http.Client{Transport: handlerTransport{h}}
	NewManager(ManagerArgs{Cli: cli})
	resp, err := cli.Get("https://app.oauth-client.dev/from")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Request.URL.Path != "/to" {
		t.Errorf("shared client stopped at %s with %d, want it to follow the redirect", resp.Request.URL, resp.StatusCode)
	}
}

func TestClientDocumentContentType(t *testing.T) {
	for _, tt := range []struct {
		contentType string
		metadata    string // the refusal, or empty if accepted
		jwks        string
	}{
		{"application/json", "", ""},
		{"application/json; charset=utf-8", "", ""},
		{"Application/JSON ;charset=utf-8", "", ""},
		{"text/html", "Unexpected response Content-Type (text/html)", "Unexpected response Content-Type (text/html)"},
		{"text/plain; charset=utf-8", "Unexpected response Content-Type (text/plain)", "Unexpected response Content-Type (text/plain)"},
		{"application/ld+json", "Unexpected response Content-Type (application/ld+json)", "Unexpected response Content-Type (application/ld+json)"},
		// The reference requires the header on metadata only.
		{"", "Missing response Content-Type header", ""},
	} {
		t.Run(tt.contentType, func(t *testing.T) {
			m, _ := testManager(map[string]document{"/client-metadata.json": {contentType: tt.contentType, body: publicClient}})
			_, err := m.GetClient(t.Context(), testClientID)
			if tt.metadata != "" {
				wantOAuthError(t, err, "invalid_client_metadata", noMetadata+tt.metadata)
			} else if err != nil {
				t.Errorf("metadata refused: %v", err)
			}

			m, _ = testManager(map[string]document{
				"/client-metadata.json": {contentType: "application/json", body: confidentialClient},
				"/jwks.json":            {contentType: tt.contentType, body: oneKey},
			})
			_, err = m.GetClient(t.Context(), testClientID)
			if tt.jwks != "" {
				wantOAuthError(t, err, "invalid_client_metadata", noJwks+tt.jwks)
			} else if err != nil {
				t.Errorf("jwks refused: %v", err)
			}
		})
	}
}

func TestClientDocumentSizeLimit(t *testing.T) {
	pad := func(body string, size int) string { return body + strings.Repeat(" ", size-len(body)) }
	for _, tt := range []struct {
		name    string
		size    int
		header  http.Header
		refused bool
	}{
		{"at the limit", 512 * 1024, nil, false},
		{"over the limit", 512*1024 + 1, nil, true},
		{"declared over the limit", 1024, http.Header{"Content-Length": {"524289"}}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := testManager(map[string]document{"/client-metadata.json": {contentType: "application/json", body: pad(publicClient, tt.size), header: tt.header}})
			_, err := m.GetClient(t.Context(), testClientID)
			if tt.refused {
				wantOAuthError(t, err, "invalid_client_metadata", noMetadata+"Response too large")
			} else if err != nil {
				t.Errorf("metadata refused: %v", err)
			}

			m, _ = testManager(map[string]document{
				"/client-metadata.json": {contentType: "application/json", body: confidentialClient},
				"/jwks.json":            {contentType: "application/json", body: pad(oneKey, tt.size), header: tt.header},
			})
			_, err = m.GetClient(t.Context(), testClientID)
			if tt.refused {
				wantOAuthError(t, err, "invalid_client_metadata", noJwks+"Response too large")
			} else if err != nil {
				t.Errorf("jwks refused: %v", err)
			}
		})
	}
}
