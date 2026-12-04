package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/identity"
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

func TestNormalizeAndValidateHandle(t *testing.T) {
	s := handleDomainsServer(t)
	cache := identity.NewMemCache(10)
	if err := cache.PutDid("alice.custom.com", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	ctx := context.Background()

	cases := []struct {
		handle, did, want, code string
	}{
		{"Alice.Example.Social", "", "alice.example.social", ""},
		{"al.example.social", "", "", "InvalidHandle"},
		{"averyveryverylonghandle.example.social", "", "", "InvalidHandle"},
		{"a.b.example.social", "", "", "InvalidHandle"},
		{"alice.example.internal", "", "", "InvalidHandle"},
		{"not a handle", "", "", "InvalidHandle"},
		{"alice.custom.com", "", "", "UnsupportedDomain"},
		{"alice.custom.com", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "alice.custom.com", ""},
		{"alice.custom.com", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "", "InvalidRequest"},
	}
	for _, c := range cases {
		got, herr := s.normalizeAndValidateHandle(ctx, c.handle, c.did)
		code := ""
		if herr != nil {
			code = herr.code
		}
		if code != c.code || (c.code == "" && got != c.want) {
			t.Errorf("%q (did %q): got %q, %q, want %q, %q", c.handle, c.did, got, code, c.want, c.code)
		}
	}
}

func TestNormalizeAndValidateHandleRefusesTheHostname(t *testing.T) {
	s := handleDomainsServer(t)
	s.config.Hostname = "pds.example.social"
	if _, herr := s.normalizeAndValidateHandle(context.Background(), "PDS.example.social", ""); herr == nil || herr.code != "InvalidHandle" {
		t.Fatalf("the PDS hostname was accepted as a handle: %v", herr)
	}
	if got, herr := s.normalizeAndValidateHandle(context.Background(), "alice.example.social", ""); herr != nil || got != "alice.example.social" {
		t.Fatalf("a handle beside the hostname was refused: %q %v", got, herr)
	}
}

func TestCreateAccountRefusesHandlesOutsideTheDomains(t *testing.T) {
	s := handleDomainsServer(t)
	for handle, code := range map[string]string{
		"bright-flint.pds.internal": "InvalidHandle",
		"alice.custom.com":          "UnsupportedDomain",
	} {
		body, _ := json.Marshal(map[string]string{"handle": handle, "email": "a@test.invalid", "password": "correct-horse-battery-staple"})
		c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.createAccount", string(body), nil)
		if err := s.handleCreateAccount(c); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), code) {
			t.Errorf("%s: got %d %s, want 400 %s", handle, rec.Code, rec.Body.String(), code)
		}
	}
}
