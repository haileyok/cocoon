package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An app is the URL its metadata comes from, so whoever decides what that URL
// answers can attest as the app. That must not be someone the app's site
// redirects to, or whose upload it serves: an attacker with keys of their own
// would get a space's contents as an app its authority trusts.
func TestSpaceAttestationCannotBorrowAnotherSite(t *testing.T) {
	a := newAttestNet(t)
	attacker := a.net.newMockClientApp(clientAppOpts{})
	key, err := attacker.key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	evil := func(w http.ResponseWriter, contentType, clientID string) {
		w.Header().Set("Content-Type", contentType)
		_ = json.NewEncoder(w).Encode(attestClientMetadata(clientID, map[string]any{"jwks": map[string]any{"keys": []any{key}}}))
	}

	// The trusted app's site: it moved its metadata, and has an open redirect
	// and a place for users' files.
	var site, evilSite *httptest.Server
	evilSite = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jwks.json" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{key}})
			return
		}
		evil(w, "application/json", evilSite.URL+"/metadata.json")
	}))
	t.Cleanup(evilSite.Close)
	site = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		self := "http://" + r.Host + r.URL.RequestURI()
		switch r.URL.Path {
		case "/moved.json":
			http.Redirect(w, r, evilSite.URL+"/metadata.json", http.StatusMovedPermanently)
		case "/go":
			http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
		case "/app.json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(attestClientMetadata(self, map[string]any{"jwks_uri": site.URL + "/moved-keys.json"}))
		case "/moved-keys.json":
			http.Redirect(w, r, evilSite.URL+"/jwks.json", http.StatusFound)
		case "/uploads/notes.txt":
			evil(w, "text/plain; charset=utf-8", self)
		case "/uploads/untyped":
			w.Header()["Content-Type"] = nil
			_ = json.NewEncoder(w).Encode(attestClientMetadata(self, map[string]any{"jwks": map[string]any{"keys": []any{key}}}))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(site.Close)

	// A managing app that goes by the site of the app that asks.
	manager := a.net.newMockService("space_app", func(r *http.Request, _ mockCall) (int, any) {
		return 200, map[string]any{"read": strings.HasPrefix(r.URL.Query().Get("clientId"), site.URL+"/"), "write": false}
	})
	managed := createSpace(t, a.alice, spaceOpts{skey: "managed", policy: managedPolicy(manager.serviceRef(), nil)})

	for _, tc := range []struct{ name, clientID string }{
		{"its metadata moved to the attacker's site", site.URL + "/moved.json"},
		{"its keys moved to the attacker's site", site.URL + "/app.json"},
		{"an open redirect on the trusted site", site.URL + "/go?to=" + evilSite.URL + "/metadata.json"},
		{"an upload on the trusted site", site.URL + "/uploads/notes.txt"},
		{"an upload served without a type", site.URL + "/uploads/untyped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attest := func() string { return attacker.attest(t, a.hostAud(), attestOpts{iss: tc.clientID}) }
			allowing := a.attestSpace(t, tc.clientID)
			for what, sp := range map[string]string{"allowedApps": allowing, "managing app": managed} {
				if res := a.attestExchange(t, sp, attest()); res.status == 200 {
					t.Errorf("%s: the attacker was given a credential as %s", what, tc.clientID)
				} else {
					attestRejected(t, res, "Could not resolve client")
				}
			}
		})
	}
	// None of those URLs is an app that a space would list by mistake: the
	// list is compared with the whole URL.
	t.Run("a space that lists another URL of the site", func(t *testing.T) {
		sp := a.attestSpace(t, site.URL+"/client-metadata.json")
		res := a.attestExchange(t, sp, attacker.attest(t, a.hostAud(), attestOpts{iss: site.URL + "/go?to=" + evilSite.URL + "/metadata.json"}))
		if res.status == 200 {
			t.Fatalf("the attacker was given a credential")
		}
	})
}
