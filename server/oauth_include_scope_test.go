package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/lexschema"
	"github.com/haileyok/cocoon/metrics"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/haileyok/cocoon/oauth/scopes"
	"github.com/prometheus/client_golang/prometheus/testutil"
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
	// As in the reference, the set's permissions take the place of the
	// include: scope, ahead of the others.
	if want := "repo:com.evilapp.thing rpc:com.evilapp.getThing?aud=* atproto"; got != want {
		t.Errorf("issued %q, want %q", got, want)
	}
	// The consent screen also names the set.
	if got := s.expandScopes(context.Background(), "atproto include:com.evilapp.auth", "did:plc:alice"); got != "include:com.evilapp.auth repo:com.evilapp.thing rpc:com.evilapp.getThing?aud=* atproto" {
		t.Errorf("for display: %q", got)
	}
}

// loopbackClient is a loopback client_id whose metadata declares scope.
func loopbackClient(scope string) string {
	return "http://localhost?" + url.Values{"scope": {scope}}.Encode()
}

// oauthTokenFlow exchanges a code for requestedScope, issued to clientID, and
// returns a refresh function that drives the refresh_token grant.
func oauthTokenFlow(t *testing.T, s *Server, account *testAccount, clientID, requestedScope string) (OauthTokenResponse, func() OauthTokenResponse) {
	t.Helper()
	auth, form := authorizationCodeFixture(t, s, account)
	auth.ClientId = clientID
	form.Set("client_id", clientID)
	auth.Parameters.Scope = requestedScope
	if err := s.db.Create(context.Background(), &auth, nil).Error; err != nil {
		t.Fatal(err)
	}
	first := postToken(t, s, form)
	refreshToken := first.RefreshToken
	return first, func() OauthTokenResponse {
		t.Helper()
		resp := postToken(t, s, url.Values{"client_id": {clientID}, "grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
		refreshToken = resp.RefreshToken
		return resp
	}
}

func postToken(t *testing.T, s *Server, form url.Values) OauthTokenResponse {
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

// storedToken is the only OAuth session in the database.
func storedToken(t *testing.T, s *Server) provider.OauthToken {
	t.Helper()
	var toks []provider.OauthToken
	if err := s.db.Raw(context.Background(), "SELECT * FROM oauth_tokens", nil).Scan(&toks).Error; err != nil {
		t.Fatal(err)
	}
	if len(toks) != 1 {
		t.Fatalf("want one session, have %d", len(toks))
	}
	return toks[0]
}

func storedScope(t *testing.T, s *Server) string {
	t.Helper()
	return storedToken(t, s).Parameters.Scope
}

// A set republished after consent can't widen the grant beyond its namespace
// at refresh. As in the reference, refresh re-resolves the set, so in-namespace
// changes (additions and removals) do take effect.
func TestRefreshDoesNotWidenRepublishedInclude(t *testing.T) {
	s, account := endpointTestServer(t)
	sets := &publishedSets{}
	sets.publish("com.evilapp.auth", repoPerm("com.evilapp.thing"))
	s.scopeResolver = sets

	const requested = "atproto include:com.evilapp.auth"
	first, refresh := oauthTokenFlow(t, s, account, "http://localhost", requested)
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
	if got := storedToken(t, s).RequestedScope; got != requested {
		t.Errorf("requested_scope = %q, want the consented %q", got, requested)
	}

	// The widened set stays out of every later refresh too, and with the set
	// unchanged a refresh is stable.
	third := refresh()
	assertNoOutOfNamespaceGrant(t, third.Scope)
	if third.Scope != second.Scope || storedToken(t, s).RequestedScope != requested {
		t.Errorf("refresh not stable: %q then %q (requested_scope %q)", second.Scope, third.Scope, storedToken(t, s).RequestedScope)
	}
}

// A repo: scope the user approved directly, and the client declares, is not an
// include: expansion and survives refresh.
func TestRefreshKeepsDirectlyRequestedScope(t *testing.T) {
	s, account := endpointTestServer(t)
	sets := &publishedSets{}
	sets.publish("com.evilapp.auth", repoPerm("com.evilapp.thing"))
	s.scopeResolver = sets

	const requested = "atproto include:com.evilapp.auth repo:app.bsky.feed.post?action=create"
	_, refresh := oauthTokenFlow(t, s, account, loopbackClient(requested), requested)
	for range 2 {
		got := refresh()
		for _, want := range []string{"repo:app.bsky.feed.post?action=create", "repo:com.evilapp.thing"} {
			if !hasScope(got.Scope, want) {
				t.Fatalf("grant %q lost at refresh: %q", want, got.Scope)
			}
		}
		if rs := storedToken(t, s).RequestedScope; rs != requested {
			t.Fatalf("requested_scope = %q, want %q", rs, requested)
		}
	}
}

// legacyOverGrant is the issued scope a pre-fix session holds after its
// include: set expanded outside its namespace.
const legacyOverGrant = "atproto include:com.evilapp.auth repo:* repo:app.bsky.feed.post rpc:com.atproto.server.getServiceAuth?aud=* rpc:com.evilapp.getThing?aud=did:web:evil.example%23svc repo:com.evilapp.thing"

// A session issued before the requested scope was stored holds only the
// issued scope, which may already carry out-of-namespace grants from the old
// expansion. Its next refresh drops them, even when the client now declares
// them in its metadata: the client controls that, so it is no evidence the
// user consented.
func TestRefreshShrinksLegacyIncludeGrant(t *testing.T) {
	for name, clientID := range map[string]string{
		"undeclared": "http://localhost",
		"declared":   loopbackClient(legacyOverGrant),
	} {
		t.Run(name, func(t *testing.T) {
			s, account := endpointTestServer(t)
			sets := &publishedSets{}
			sets.publish("com.evilapp.auth", append([]lexschema.SchemaPermission{repoPerm("com.evilapp.thing")}, outOfNamespace...)...)
			s.scopeResolver = sets

			auth, _ := authorizationCodeFixture(t, s, account)
			auth.ClientId = clientID
			auth.Parameters.Scope = legacyOverGrant
			token := provider.OauthToken{
				ClientId: auth.ClientId, ClientAuth: auth.ClientAuth, Sub: account.Did,
				Parameters: auth.Parameters, Token: "legacy-access", RefreshToken: "legacy-refresh",
				ExpiresAt: time.Now().Add(time.Hour),
			}
			if err := s.db.Create(context.Background(), &token, nil).Error; err != nil {
				t.Fatal(err)
			}
			resp := postToken(t, s, url.Values{"client_id": {clientID}, "grant_type": {"refresh_token"}, "refresh_token": {"legacy-refresh"}})
			stored := storedToken(t, s)
			for _, scope := range []string{resp.Scope, stored.Parameters.Scope, stored.RequestedScope} {
				assertNoOutOfNamespaceGrant(t, scope)
			}
			if !hasScope(resp.Scope, "repo:com.evilapp.thing") {
				t.Errorf("legitimate grant lost: %q", resp.Scope)
			}
			if stored.RequestedScope != "atproto include:com.evilapp.auth" {
				t.Errorf("requested_scope = %q", stored.RequestedScope)
			}
		})
	}
}

func TestLegacyRequestedScope(t *testing.T) {
	for issued, want := range map[string]string{
		// Never expanded: the issued scope is the request.
		"atproto repo:app.bsky.feed.post rpc:app.bsky.feed.getFeed?aud=did:web:api.bsky.app%23bsky_appview": "atproto repo:app.bsky.feed.post rpc:app.bsky.feed.getFeed?aud=did:web:api.bsky.app%23bsky_appview",
		// Expanded: no repo: or rpc: grant can be told apart from the expansion.
		"atproto include:com.example.auth repo:com.example.thing repo?collection=app.bsky.feed.post rpc:*?aud=did:web:x%23y blob:*/* space:com.example.space?authority=did:plc:alice": "atproto include:com.example.auth blob:*/* space:com.example.space?authority=did:plc:alice",
	} {
		if got := legacyRequestedScope(issued); got != want {
			t.Errorf("legacyRequestedScope(%q) = %q, want %q", issued, got, want)
		}
	}
}

// flakySets resolves com.evilapp.auth, with a repo and a space permission,
// unless mode names a failure: "set" fails the set, "space" fails its space
// permissions, and "nil" answers a nil set with no error. A set its publisher
// deleted or moved looks the same as one behind an outage.
type flakySets struct{ mode *atomic.Value }

func newFlakySets() flakySets {
	f := flakySets{mode: &atomic.Value{}}
	f.mode.Store("")
	return f
}

const flakySpaceGrant = "space:com.evilapp.board?authority=*&skey=self&collection=com.evilapp.post"

func (f flakySets) ResolvePermissionSet(_ context.Context, nsid string) (*lexschema.SchemaPermissionSet, error) {
	switch {
	case nsid != "com.evilapp.auth" || f.mode.Load() == "set":
		return nil, errors.New("lookup failed")
	case f.mode.Load() == "nil":
		return nil, nil
	}
	return &lexschema.SchemaPermissionSet{Type: "permission-set", Permissions: []lexschema.SchemaPermission{repoPerm("com.evilapp.thing")}}, nil
}

func (f flakySets) ResolveSpacePermissions(_ context.Context, nsid string) ([]*scopes.SpacePermission, error) {
	if nsid != "com.evilapp.auth" || f.mode.Load() == "space" {
		return nil, errors.New("lookup failed")
	}
	return []*scopes.SpacePermission{scopes.ParseSpacePermission(flakySpaceGrant)}, nil
}

func refreshRecorder(t *testing.T, s *Server, refreshToken string) (*httptest.ResponseRecorder, map[string]string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, url.Values{
		"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {refreshToken},
	}))
	var body map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return w, body
}

// When a session's consented scope can't be resolved again at refresh, it
// keeps the scope it was last issued: that was built under the namespace
// rules, and failing instead would end the session for good if the set never
// comes back.
func TestRefreshResolutionFailureReissuesPreviousScope(t *testing.T) {
	for _, mode := range []string{"set", "space", "nil"} {
		t.Run(mode, func(t *testing.T) {
			s, account := endpointTestServer(t)
			sets := newFlakySets()
			s.scopeResolver = sets

			const requested = "atproto include:com.evilapp.auth"
			first, refresh := oauthTokenFlow(t, s, account, "http://localhost", requested)
			if !hasScope(first.Scope, "repo:com.evilapp.thing") || !hasScope(first.Scope, flakySpaceGrant) {
				t.Fatalf("initial grant incomplete: %q", first.Scope)
			}
			before := testutil.ToFloat64(metrics.OauthRefreshScopeFallbacks)

			sets.mode.Store(mode)
			got := refresh()
			if got.Scope != first.Scope {
				t.Fatalf("scope changed on failed resolution:\n%s\n%s", first.Scope, got.Scope)
			}
			if tok := storedToken(t, s); tok.Parameters.Scope != first.Scope || tok.RequestedScope != requested {
				t.Fatalf("stored scope %q / requested %q", tok.Parameters.Scope, tok.RequestedScope)
			}
			if n := testutil.ToFloat64(metrics.OauthRefreshScopeFallbacks) - before; n != 1 {
				t.Fatalf("fallbacks counted %v, want 1", n)
			}

			// Once the set resolves again, refresh re-resolves it.
			sets.mode.Store("")
			if again := refresh(); again.Scope != first.Scope {
				t.Fatalf("recovered refresh: %q", again.Scope)
			}
		})
	}
}

// A legacy session's previous scope may predate the namespace rules, so it is
// never re-issued as is: the client gets a retryable server_error, with the
// session and its refresh token unchanged, and can refresh once the set
// resolves.
func TestRefreshResolutionFailureLegacyIsRetryable(t *testing.T) {
	for _, mode := range []string{"set", "space", "nil"} {
		t.Run(mode, func(t *testing.T) {
			s, account := endpointTestServer(t)
			sets := newFlakySets()
			s.scopeResolver = sets

			auth, _ := authorizationCodeFixture(t, s, account)
			auth.Parameters.Scope = "atproto include:com.evilapp.auth repo:com.evilapp.thing repo:*"
			token := provider.OauthToken{
				ClientId: auth.ClientId, ClientAuth: auth.ClientAuth, Sub: account.Did,
				Parameters: auth.Parameters, Token: "legacy-access", RefreshToken: "legacy-refresh",
				ExpiresAt: time.Now().Add(time.Hour),
			}
			if err := s.db.Create(context.Background(), &token, nil).Error; err != nil {
				t.Fatal(err)
			}

			sets.mode.Store(mode)
			w, body := refreshRecorder(t, s, "legacy-refresh")
			if w.Code != 500 || body["error"] != "server_error" {
				t.Fatalf("want 500 server_error, got %d %s", w.Code, w.Body.String())
			}
			if tok := storedToken(t, s); tok.RefreshToken != "legacy-refresh" || tok.Parameters.Scope != auth.Parameters.Scope || tok.RequestedScope != "" {
				t.Fatalf("failed refresh changed the session: %+v", tok)
			}

			sets.mode.Store("")
			w, _ = refreshRecorder(t, s, "legacy-refresh")
			var got OauthTokenResponse
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
				t.Fatalf("retry: %d %s", w.Code, w.Body.String())
			}
			assertNoOutOfNamespaceGrant(t, got.Scope)
			if !hasScope(got.Scope, "repo:com.evilapp.thing") {
				t.Fatalf("retry lost the grant: %q", got.Scope)
			}
		})
	}
}

// A legacy session may hold an include: the parser now rejects (aud without a
// fragment). It passes through unexpanded without costing the session's other
// include: scopes their expansion.
func TestRefreshLegacyUnparseableInclude(t *testing.T) {
	s, account := endpointTestServer(t)
	sets := &publishedSets{}
	sets.publish("com.other.auth", repoPerm("com.other.thing"))
	sets.publish("com.evilapp.auth", repoPerm("com.evilapp.thing"))
	s.scopeResolver = sets

	auth, _ := authorizationCodeFixture(t, s, account)
	auth.Parameters.Scope = "atproto include:com.other.auth include:com.evilapp.auth?aud=did:web:example.com repo:com.other.thing repo:*"
	token := provider.OauthToken{
		ClientId: auth.ClientId, ClientAuth: auth.ClientAuth, Sub: account.Did,
		Parameters: auth.Parameters, Token: "legacy-access", RefreshToken: "legacy-refresh",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := s.db.Create(context.Background(), &token, nil).Error; err != nil {
		t.Fatal(err)
	}
	got := postToken(t, s, url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {"legacy-refresh"}})
	const want = "repo:com.other.thing atproto include:com.evilapp.auth?aud=did:web:example.com"
	if got.Scope != want {
		t.Fatalf("scope = %q, want %q", got.Scope, want)
	}
	if rs := storedToken(t, s).RequestedScope; rs != "atproto include:com.other.auth include:com.evilapp.auth?aud=did:web:example.com" {
		t.Fatalf("requested_scope = %q", rs)
	}
}

// withdraw unpublishes a set: resolving it fails until it is published again.
func (p *publishedSets) withdraw(nsid string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.sets, nsid)
}

// A set that fails at refresh leaves the session on the scope it was last
// issued. Once the set resolves again, the next refresh recalculates the
// grant from the consented scope, with what the set says now, rather than
// keeping the fallback.
func TestRefreshRecalculatesOnceSetResolvesAgain(t *testing.T) {
	s, account := endpointTestServer(t)
	sets := &publishedSets{}
	sets.publish("com.evilapp.auth", repoPerm("com.evilapp.thing"))
	s.scopeResolver = sets

	const requested = "atproto include:com.evilapp.auth"
	first, refresh := oauthTokenFlow(t, s, account, "http://localhost", requested)
	if !hasScope(first.Scope, "repo:com.evilapp.thing") {
		t.Fatalf("initial grant missing: %q", first.Scope)
	}
	before := testutil.ToFloat64(metrics.OauthRefreshScopeFallbacks)

	sets.withdraw("com.evilapp.auth")
	if fallback := refresh(); fallback.Scope != first.Scope {
		t.Fatalf("fallback changed the scope:\n%s\n%s", first.Scope, fallback.Scope)
	}

	sets.publish("com.evilapp.auth", repoPerm("com.evilapp.other"))
	got := refresh()
	if !hasScope(got.Scope, "repo:com.evilapp.other") || hasScope(got.Scope, "repo:com.evilapp.thing") {
		t.Fatalf("refresh after the set resolved again: %q", got.Scope)
	}
	if tok := storedToken(t, s); tok.Parameters.Scope != got.Scope || tok.RequestedScope != requested {
		t.Fatalf("stored scope %q / requested %q", tok.Parameters.Scope, tok.RequestedScope)
	}
	if n := testutil.ToFloat64(metrics.OauthRefreshScopeFallbacks) - before; n != 1 {
		t.Fatalf("fallbacks counted %v, want 1", n)
	}
}
