package server

import (
	"net/http"
	"testing"
)

func TestTLSCheck(t *testing.T) {
	s := handleDomainsServer(t)
	s.createTestAccount(t, "alice.example.social")

	cases := map[string]int{
		testHostname:            http.StatusOK,
		"alice.example.social":  http.StatusOK,
		"ALICE.example.social":  http.StatusOK,
		"nobody.example.social": http.StatusNotFound,
		"example.social":        http.StatusNotFound,
		"alice." + testHostname: http.StatusBadRequest,
		"example.com":           http.StatusBadRequest,
		"":                      http.StatusBadRequest,
	}
	for domain, want := range cases {
		e, rec := newRequestContext(http.MethodGet, "/tls-check?domain="+domain, "", nil)
		if err := s.handleTLSCheck(e); err != nil {
			t.Fatal(err)
		}
		if rec.Code != want {
			t.Errorf("%q: got %d %s, want %d", domain, rec.Code, rec.Body.String(), want)
		}
	}

	// An existing account on the bare root of a separate handle domain keeps TLS eligibility.
	s.createTestAccount(t, "example.social")
	e, rec := newRequestContext(http.MethodGet, "/tls-check?domain=example.social", "", nil)
	if err := s.handleTLSCheck(e); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("existing root account tls-check: got %d %s, want 200", rec.Code, rec.Body.String())
	}
}
