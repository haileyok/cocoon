package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestHandleDomainsFor(t *testing.T) {
	got, err := handleDomainsFor("pds.example.com", nil)
	if err != nil || !reflect.DeepEqual(got, []string{".pds.example.com"}) {
		t.Fatalf("default: got %v, %v", got, err)
	}

	got, err = handleDomainsFor("pds.example.com", []string{" .Example.Social ", ".other.example"})
	if err != nil || !reflect.DeepEqual(got, []string{".example.social", ".other.example"}) {
		t.Fatalf("configured: got %v, %v", got, err)
	}

	for _, bad := range [][]string{{"example.social"}, {"."}, {""}} {
		if _, err := handleDomainsFor("pds.example.com", bad); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func handleDomainsServer(t *testing.T) *Server {
	t.Helper()
	s := newTestServer(t)
	s.config.HandleDomains = []string{".example.social"}
	return s
}

func TestDescribeServerOffersHandleDomains(t *testing.T) {
	s := handleDomainsServer(t)
	e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.server.describeServer", "", nil)
	if err := s.handleDescribeServer(e); err != nil {
		t.Fatal(err)
	}
	var body ComAtprotoServerDescribeServerResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(body.AvailableUserDomains, []string{".example.social"}) {
		t.Fatalf("availableUserDomains = %v", body.AvailableUserDomains)
	}
}

func atprotoDid(t *testing.T, s *Server, host string) *httptest.ResponseRecorder {
	t.Helper()
	e, rec := newRequestContext(http.MethodGet, "/.well-known/atproto-did", "", nil)
	e.Request().Host = host
	if err := s.handleAtprotoDid(e); err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestAtprotoDidServesHandleDomains(t *testing.T) {
	s := handleDomainsServer(t)
	acct := s.createTestAccount(t, "alice.example.social")

	if rec := atprotoDid(t, s, "alice.example.social"); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != acct.Did {
		t.Fatalf("handle on the handle domain: %d %q", rec.Code, rec.Body.String())
	}
	if rec := atprotoDid(t, s, "nobody.example.social"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown handle: %d", rec.Code)
	}
	if rec := atprotoDid(t, s, "alice."+testHostname); rec.Code != http.StatusNotFound {
		t.Fatalf("a name under the hostname is not a handle domain any more: %d", rec.Code)
	}
	if rec := atprotoDid(t, s, testHostname); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != s.config.Did {
		t.Fatalf("hostname still answers with the server DID: %d %q", rec.Code, rec.Body.String())
	}
}

func TestResolveHandleAnswersHandleDomainsLocally(t *testing.T) {
	s := handleDomainsServer(t)
	acct := s.createTestAccount(t, "alice.example.social")

	resolve := func(handle string) *httptest.ResponseRecorder {
		e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.identity.resolveHandle?handle="+handle, "", nil)
		if err := s.handleResolveHandle(e); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	// s.passport is nil here, so these only pass without a network lookup.
	if rec := resolve("alice.example.social"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), acct.Did) {
		t.Fatalf("local handle: %d %q", rec.Code, rec.Body.String())
	}
	rec := resolve("nobody.example.social")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "HandleNotFound") {
		t.Fatalf("unknown handle on a handle domain: %d %q", rec.Code, rec.Body.String())
	}
}
