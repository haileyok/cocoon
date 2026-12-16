package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/lexschema"
	"github.com/haileyok/cocoon/oauth/provider"
)

// publishedSets is a permission-set resolver whose sets can be republished
// mid-test, as their authority can at any time.
type publishedSets struct {
	mu   sync.Mutex
	sets map[string][]lexschema.SchemaPermission
}

func (p *publishedSets) publish(nsid string, perms ...lexschema.SchemaPermission) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sets == nil {
		p.sets = map[string][]lexschema.SchemaPermission{}
	}
	p.sets[nsid] = perms
}

func (p *publishedSets) ResolvePermissionSet(_ context.Context, nsid string) (*lexschema.SchemaPermissionSet, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	perms, ok := p.sets[nsid]
	if !ok {
		return nil, errors.New("not found")
	}
	return &lexschema.SchemaPermissionSet{Type: "permission-set", Permissions: perms}, nil
}

func repoPerm(collections ...string) lexschema.SchemaPermission {
	return lexschema.SchemaPermission{Type: "permission", Resource: "repo", Collection: collections}
}

func rpcPerm(aud string, lxm ...string) lexschema.SchemaPermission {
	return lexschema.SchemaPermission{Type: "permission", Resource: "rpc", Audience: aud, LXM: lxm}
}

// Grants a set must never carry outside its own namespace.
var outOfNamespace = []lexschema.SchemaPermission{
	repoPerm("*"),
	repoPerm("app.bsky.feed.post"),
	repoPerm("com.evilapp.thing", "app.bsky.graph.follow"),
	rpcPerm("*", "*"),
	rpcPerm("*", "com.atproto.server.getServiceAuth"),
	rpcPerm("did:web:evil.example#svc", "com.evilapp.getThing"),
}

func assertNoOutOfNamespaceGrant(t *testing.T, scope string) {
	t.Helper()
	for _, tok := range strings.Fields(scope) {
		if strings.HasPrefix(tok, "repo:") || strings.HasPrefix(tok, "repo?") || strings.HasPrefix(tok, "rpc:") || strings.HasPrefix(tok, "rpc?") {
			if strings.Contains(tok, "*?") || strings.HasSuffix(tok, ":*") || strings.Contains(tok, "app.bsky.") ||
				strings.Contains(tok, "com.atproto.") || strings.Contains(tok, "evil.example") {
				t.Errorf("scope %q carries out-of-namespace grant %q", scope, tok)
			}
		}
	}
}

func hasScope(scope, want string) bool {
	for _, tok := range strings.Fields(scope) {
		if tok == want {
			return true
		}
	}
	return false
}

// A permission set only grants what lies under its own namespace authority.
func TestIssueScopeLimitsIncludeToNamespace(t *testing.T) {
	s := newTestServer(t)
	sets := &publishedSets{}
	sets.publish("com.evilapp.auth", append([]lexschema.SchemaPermission{
		repoPerm("com.evilapp.thing"),
		rpcPerm("*", "com.evilapp.getThing"),
	}, outOfNamespace...)...)
	s.scopeResolver = sets

	got, err := s.issueScope(context.Background(), "atproto include:com.evilapp.auth", "did:plc:alice")
	if err != nil {
		t.Fatal(err)
	}
	assertNoOutOfNamespaceGrant(t, got)
	for _, want := range []string{"atproto", "include:com.evilapp.auth", "repo:com.evilapp.thing", "rpc:com.evilapp.getThing?aud=*"} {
		if !hasScope(got, want) {
			t.Errorf("legitimate grant %q missing from %q", want, got)
		}
	}
}

// oauthTokenFlow exchanges a code for requestedScope and returns a refresh
// function that drives the refresh_token grant.
func oauthTokenFlow(t *testing.T, s *Server, account *testAccount, requestedScope string) (OauthTokenResponse, func() OauthTokenResponse) {
	t.Helper()
	auth, form := authorizationCodeFixture(t, s, account)
	auth.Parameters.Scope = requestedScope
	if err := s.db.Create(context.Background(), &auth, nil).Error; err != nil {
		t.Fatal(err)
	}
	post := func(form url.Values) OauthTokenResponse {
		t.Helper()
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, form))
		if w.Code != 200 {
			t.Fatalf("token endpoint: %d %s", w.Code, w.Body.String())
		}
		var resp OauthTokenResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	first := post(form)
	refreshToken := first.RefreshToken
	return first, func() OauthTokenResponse {
		t.Helper()
		resp := post(url.Values{"client_id": {auth.ClientId}, "grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
		refreshToken = resp.RefreshToken
		return resp
	}
}

func storedScope(t *testing.T, s *Server) string {
	t.Helper()
	var tok provider.OauthToken
	if err := s.db.Raw(context.Background(), "SELECT * FROM oauth_tokens", nil).Scan(&tok).Error; err != nil {
		t.Fatal(err)
	}
	return tok.Parameters.Scope
}

// A set republished after consent can't widen the grant beyond its namespace
// at refresh. As in the reference, refresh re-resolves the set, so in-namespace
// changes (additions and removals) do take effect.
func TestRefreshDoesNotWidenRepublishedInclude(t *testing.T) {
	s, account := endpointTestServer(t)
	sets := &publishedSets{}
	sets.publish("com.evilapp.auth", repoPerm("com.evilapp.thing"))
	s.scopeResolver = sets

	first, refresh := oauthTokenFlow(t, s, account, "atproto include:com.evilapp.auth")
	if !hasScope(first.Scope, "repo:com.evilapp.thing") {
		t.Fatalf("initial grant missing: %q", first.Scope)
	}

	sets.publish("com.evilapp.auth", append([]lexschema.SchemaPermission{repoPerm("com.evilapp.other")}, outOfNamespace...)...)
	second := refresh()
	assertNoOutOfNamespaceGrant(t, second.Scope)
	assertNoOutOfNamespaceGrant(t, storedScope(t, s))
	if !hasScope(second.Scope, "repo:com.evilapp.other") {
		t.Errorf("in-namespace republish not applied: %q", second.Scope)
	}
	if hasScope(second.Scope, "repo:com.evilapp.thing") {
		t.Errorf("permission removed from the set still granted: %q", second.Scope)
	}

	// The widened set stays out of every later refresh too.
	assertNoOutOfNamespaceGrant(t, refresh().Scope)
}

// A session issued before the requested scope was stored holds only the
// issued scope, which may already carry out-of-namespace grants from the old
// expansion. Its next refresh drops them.
func TestRefreshShrinksLegacyIncludeGrant(t *testing.T) {
	s, account := endpointTestServer(t)
	sets := &publishedSets{}
	sets.publish("com.evilapp.auth", append([]lexschema.SchemaPermission{repoPerm("com.evilapp.thing")}, outOfNamespace...)...)
	s.scopeResolver = sets

	auth, _ := authorizationCodeFixture(t, s, account)
	auth.Parameters.Scope = "atproto include:com.evilapp.auth repo:* repo:app.bsky.feed.post rpc:com.atproto.server.getServiceAuth?aud=* rpc:com.evilapp.getThing?aud=did:web:evil.example%23svc repo:com.evilapp.thing"
	token := provider.OauthToken{
		ClientId: auth.ClientId, ClientAuth: auth.ClientAuth, Sub: account.Did,
		Parameters: auth.Parameters, Token: "legacy-access", RefreshToken: "legacy-refresh",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := s.db.Create(context.Background(), &token, nil).Error; err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, url.Values{
		"client_id": {auth.ClientId}, "grant_type": {"refresh_token"}, "refresh_token": {"legacy-refresh"},
	}))
	if w.Code != 200 {
		t.Fatalf("refresh: %d %s", w.Code, w.Body.String())
	}
	var resp OauthTokenResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	assertNoOutOfNamespaceGrant(t, resp.Scope)
	assertNoOutOfNamespaceGrant(t, storedScope(t, s))
	if !hasScope(resp.Scope, "repo:com.evilapp.thing") || !hasScope(resp.Scope, "include:com.evilapp.auth") {
		t.Errorf("legitimate grant lost: %q", resp.Scope)
	}
}
