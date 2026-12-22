package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/lexschema"
	"github.com/haileyok/cocoon/oauth/provider"
)

// stubResolver is a hermetic PermissionSetResolver: only NSIDs in valid resolve.
type stubResolver struct {
	valid map[string]bool
}

func (r stubResolver) ResolvePermissionSet(ctx context.Context, nsid string) (*lexschema.SchemaPermissionSet, error) {
	if r.valid[nsid] {
		return &lexschema.SchemaPermissionSet{}, nil
	}
	return nil, fmt.Errorf("permission set %q not found", nsid)
}

// parScopeForm builds a PAR form from a loopback client that declares the
// scope it requests, as a client must.
func parScopeForm(scope string) string {
	// A client that declares a scope twice is refused, so declare each once.
	declared := strings.Fields(scope)
	slices.Sort(declared)
	declared = slices.Compact(declared)
	form := url.Values{
		"client_id":             {"http://localhost?" + url.Values{"scope": {strings.Join(declared, " ")}}.Encode()},
		"response_type":         {"code"},
		"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
		"state":                 {"state-1"},
		"redirect_uri":          {"http://127.0.0.1/"},
		"scope":                 {scope},
	}
	return form.Encode()
}

func postPar(t *testing.T, s *Server, scope string) (int, map[string]string) {
	t.Helper()
	proof := newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)
	c, rec := newRequestContext(http.MethodPost, "/oauth/par", parScopeForm(scope), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"DPoP":         proof,
	})
	if err := s.handleOauthPar(c); err != nil {
		c.Error(err)
	}
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

// As in the reference, PAR drops the scopes it doesn't know rather than refuse
// the request, so that an app may ask for ones newer than the server. The
// stored request, which consent and issuance go by, holds the rest, each once.
func TestParDropsUnknownScopes(t *testing.T) {
	for requested, want := range map[string]string{
		"atproto foo:bar": "atproto",
		"atproto transition:bogus repo:notannsid account:bogus":                 "atproto",
		"atproto rpc:app.bsky.feed.getFeed?aud=junk repo:app.bsky.feed.post":    "atproto repo:app.bsky.feed.post",
		"atproto repo:app.bsky.feed.post repo:app.bsky.feed.post atproto":       "atproto repo:app.bsky.feed.post",
		"atproto include:site.standard.authFull?aud=did:web:example.com":        "atproto",
		"atproto include:site.standard.authFull?aud=did:web:example.com%23svc":  "atproto include:site.standard.authFull?aud=did:web:example.com%23svc",
		"atproto blob:image/png?maxSize=5 account:email?foo=bar blob:image/png": "atproto blob:image/png",
	} {
		s := newTestServer(t)
		attachOauthProvider(t, s)
		s.scopeResolver = stubResolver{valid: map[string]bool{"site.standard.authFull": true}}
		code, body := postPar(t, s, requested)
		if code != 201 {
			t.Errorf("%q: %d (%v)", requested, code, body)
			continue
		}
		var req provider.OauthAuthorizationRequest
		if err := s.db.First(t.Context(), &req).Error; err != nil {
			t.Fatal(err)
		}
		if req.Parameters.Scope != want {
			t.Errorf("%q: stored %q, want %q", requested, req.Parameters.Scope, want)
		}
	}
}

func TestParRejectsUnresolvableInclude(t *testing.T) {
	for _, scope := range []string{
		"atproto include:earth.cirrus.check.invalidnonexistentpermissionset",
		"atproto include?nsid=earth.cirrus.check.invalidnonexistentpermissionset",
	} {
		t.Run(scope, func(t *testing.T) {
			s := newTestServer(t)
			attachOauthProvider(t, s)
			s.scopeResolver = stubResolver{valid: map[string]bool{"site.standard.authFull": true}}

			code, body := postPar(t, s, scope)
			if code != 400 {
				t.Fatalf("expected 400 for unresolvable include %q, got %d (%v)", scope, code, body)
			}
			if body["error"] != "invalid_scope" {
				t.Fatalf("expected error invalid_scope, got %q", body["error"])
			}
		})
	}
}

func TestParAcceptsResolvableInclude(t *testing.T) {
	for _, scope := range []string{
		"atproto include:site.standard.authFull",
		"atproto include?nsid=site.standard.authFull",
	} {
		t.Run(scope, func(t *testing.T) {
			s := newTestServer(t)
			attachOauthProvider(t, s)
			s.scopeResolver = stubResolver{valid: map[string]bool{"site.standard.authFull": true}}

			code, body := postPar(t, s, scope)
			if code != 201 {
				t.Fatalf("expected 201 for resolvable include %q, got %d (%v)", scope, code, body)
			}
		})
	}
}

func TestParAcceptsLegacyScopes(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	// No resolver needed; legacy scopes contain no include.
	s.scopeResolver = stubResolver{valid: map[string]bool{}}

	code, body := postPar(t, s, "atproto transition:generic")
	if code != 201 {
		t.Fatalf("expected 201 for legacy scopes, got %d (%v)", code, body)
	}
}

// PAR fails on whatever would fail issuance, so the user isn't sent through
// consent to a code exchange that can't succeed.
func TestParRejectsUnresolvableIncludeSpacePermissions(t *testing.T) {
	for _, mode := range []string{"space", "nil"} {
		s := newTestServer(t)
		attachOauthProvider(t, s)
		sets := newFlakySets()
		sets.mode.Store(mode)
		s.scopeResolver = sets
		if code, body := postPar(t, s, "atproto include:com.evilapp.auth"); code != 400 || body["error"] != "invalid_scope" {
			t.Errorf("%s: expected 400 invalid_scope, got %d (%v)", mode, code, body)
		}
	}
	s := newTestServer(t)
	attachOauthProvider(t, s)
	s.scopeResolver = newFlakySets()
	if code, body := postPar(t, s, "atproto include:com.evilapp.auth"); code != 201 {
		t.Fatalf("resolvable set rejected: %d (%v)", code, body)
	}
}
