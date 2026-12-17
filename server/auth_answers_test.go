package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/identity"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// authAnswer is what an XRPC error body has in it.
type authAnswer struct {
	status         int
	Error, Message string
}

func (a authAnswer) String() string { return fmt.Sprintf("%d %s: %s", a.status, a.Error, a.Message) }

// askWith sends a request with an Authorization header, or without one if auth
// is empty.
func askWith(t *testing.T, s *Server, method, target, auth string, headers ...string) (authAnswer, http.Header) {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i+1] != "" { // an empty header isn't the same as none
			r.Header.Set(headers[i], headers[i+1])
		}
	}
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	got := authAnswer{status: w.Code}
	if w.Code >= 400 {
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s %s: %d with a body that is not JSON: %s", method, target, w.Code, w.Body)
		}
	}
	return got, w.Header()
}

const (
	adminPath     = "/xrpc/com.atproto.server.createInviteCode"
	moderatorPath = "/xrpc/com.atproto.admin.getSubjectStatus?did=did:plc:ewvi7nxzyoun6zhxrhs64oiz"
)

// The answers here are the reference's (pds/src/auth-verifier.ts).
func TestAuthorizationHeader(t *testing.T) {
	s := newRoutedTestServer(t)
	s.config.AdminPassword = "correct"
	account := s.createTestAccount(t, "alice.test")
	repo, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}

	malformed := authAnswer{400, "InvalidToken", "Malformed authorization header"}
	missing := authAnswer{401, "AuthMissing", "Authentication Required"}
	unexpected := authAnswer{400, "InvalidToken", "Unexpected authorization type"}
	notAdmin := authAnswer{401, "AuthenticationRequired", "Authentication Required"}
	for _, tc := range []struct {
		method, path, header string
		want                 authAnswer
	}{
		{"GET", getSessionPath, "", missing},
		{"GET", getSessionPath, "Bearer " + session.AccessToken, authAnswer{status: 200}},
		{"GET", getSessionPath, "bEARER " + session.AccessToken, authAnswer{status: 200}},
		{"GET", getSessionPath, "Bearer", malformed},
		{"GET", getSessionPath, session.AccessToken, malformed},
		{"GET", getSessionPath, "Bearer " + session.AccessToken + " more", malformed},
		{"GET", getSessionPath, "Bearer  " + session.AccessToken, malformed},
		{"GET", getSessionPath, "DPoP", malformed},
		{"GET", getSessionPath, "Token " + session.AccessToken, authAnswer{400, "InvalidToken", "Unsupported authorization type: Token"}},
		{"GET", getSessionPath, "Basic YWRtaW46Y29ycmVjdA==", unexpected},
		{"GET", getSessionPath, "Atproto-Space-Credential abc", unexpected},
		{"GET", getSessionPath, "Bearer abc", authAnswer{400, "InvalidToken", "Token could not be verified"}},
		{"GET", "/xrpc/app.bsky.actor.getPreferences", "Bearer", malformed},
		{"GET", "/xrpc/app.bsky.actor.getPreferences", "Token abc", authAnswer{400, "InvalidToken", "Unsupported authorization type: Token"}},
		{"POST", "/xrpc/com.atproto.server.refreshSession", "", missing},
		{"POST", "/xrpc/com.atproto.server.refreshSession", "Basic YWRtaW46Y29ycmVjdA==", missing},
		{"POST", "/xrpc/com.atproto.server.refreshSession", "Bearer", malformed},
		{"POST", "/xrpc/com.atproto.server.deleteSession", "Basic YWRtaW46Y29ycmVjdA==", missing},

		// Whatever is wrong with an admin's credentials, the answer is one.
		{"POST", adminPath, "", notAdmin},
		{"POST", adminPath, "Basic", notAdmin},
		{"POST", adminPath, "Token abc", notAdmin},
		{"POST", adminPath, "Basic YWRtaW46d3Jvbmc=", notAdmin},
		{"POST", adminPath, "Bearer " + session.AccessToken, notAdmin},
		{"GET", moderatorPath, "", notAdmin},
		{"GET", moderatorPath, "Basic YWRtaW46d3Jvbmc=", notAdmin},
		{"GET", moderatorPath, "bearer " + session.AccessToken, authAnswer{401, "BadJwtType", `Invalid jwt type "at+jwt"`}},
		{"GET", moderatorPath, "Bearer", malformed},
	} {
		got, h := askWith(t, s, tc.method, tc.path, tc.header)
		if got != tc.want {
			t.Errorf("%s with %.40q:\n got %v\nwant %v", tc.path, tc.header, got, tc.want)
		}
		// As in the reference, a header that can't be read is refused before
		// these are set, except where a refresh token is wanted or a moderation
		// service may ask. No cache keeps a 400 unasked.
		unread := (got == malformed || strings.HasPrefix(got.Message, "Unsupported")) &&
			tc.path != "/xrpc/com.atproto.server.refreshSession" && tc.path != "/xrpc/app.bsky.actor.getPreferences"
		private := h.Get("Cache-Control") == "private" && strings.Contains(strings.Join(h.Values("Vary"), ", "), "Authorization")
		if private == unread {
			t.Errorf("%s with %.40q: Cache-Control %q, Vary %q", tc.path, tc.header, h.Get("Cache-Control"), h.Values("Vary"))
		}
	}

	if _, h := askWith(t, s, "GET", "/xrpc/com.atproto.server.describeServer", ""); h.Get("Cache-Control") == "private" {
		t.Error("describeServer, which needs no credentials, is marked private")
	}
}

// The answers here are the reference's (xrpc-server/src/auth.ts verifyJwt).
func TestServiceTokenAnswers(t *testing.T) {
	s := newRoutedTestServer(t)
	account := s.createTestAccount(t, "alice.test")
	seedLocalIdentity(t, s, account)
	key, err := atcrypto.ParsePrivateK256(account.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	other, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}

	type object = map[string]any
	malformed := authAnswer{401, "BadJwt", "poorly formatted jwt"}
	mustMatch := ` jwt lexicon method ("lxm"). must match: com.atproto.repo.uploadBlob`
	for _, tc := range []struct {
		name           string
		header, claims object
		signer         *atcrypto.K256PrivateKey
		path           string
		want           authAnswer
	}{
		{name: "an access token's type", header: object{"typ": "at+jwt"}, want: authAnswer{401, "BadJwtType", `Invalid jwt type "at+jwt"`}},
		{name: "no alg", header: object{"alg": nil}, want: malformed},
		{name: "no exp", claims: object{"exp": nil}, want: malformed},
		{name: "exp is a string", claims: object{"exp": "soon"}, want: malformed},
		{name: "no aud", claims: object{"aud": nil}, want: malformed},
		{name: "no iss", claims: object{"iss": nil}, want: malformed},
		{name: "lxm is a number", claims: object{"lxm": 7}, want: malformed},
		{name: "nonce is a number", claims: object{"nonce": 7}, want: malformed},
		{name: "expired", claims: object{"exp": time.Now().Add(-time.Minute).Unix()}, want: authAnswer{401, "JwtExpired", "jwt expired"}},
		{name: "expired, and for another method", claims: object{"exp": 1, "lxm": "com.example.other"}, want: authAnswer{401, "JwtExpired", "jwt expired"}},
		{name: "for another method", claims: object{"lxm": "com.example.other"}, want: authAnswer{401, "BadJwtLexiconMethod", "bad" + mustMatch}},
		{name: "iss is not a DID", claims: object{"iss": "alice.test"}, want: authAnswer{401, "BadJwtIss", "jwt iss is not a valid did"}},
		{name: "for another service", claims: object{"aud": "did:web:other.example"}, want: authAnswer{401, "BadJwtAudience", "jwt audience does not match service did"}},
		{name: "another key", signer: other, want: authAnswer{401, "BadJwtSignature", "jwt signature does not match jwt issuer"}},
		{name: "an algorithm no DID has", header: object{"alg": "HS256"}, want: authAnswer{401, "BadJwtSignature", "could not verify jwt signature"}},
		// Elsewhere the reference takes it for a session token of its own.
		{name: "a method that takes none", path: getSessionPath, claims: object{"lxm": "com.atproto.server.getSession"}, want: authAnswer{400, "InvalidToken", "Token could not be verified"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := object{"alg": "ES256K", "typ": "JWT"}
			claims := legacyServiceClaims(s, account.Did, time.Now().Add(time.Minute))
			for _, change := range []struct{ from, to object }{{tc.header, header}, {tc.claims, claims}} {
				for k, v := range change.from {
					if v == nil {
						delete(change.to, k)
					} else {
						change.to[k] = v
					}
				}
			}
			signer, path, method := tc.signer, tc.path, http.MethodGet
			if signer == nil {
				signer = key
			}
			if path == "" {
				path, method = uploadBlobPath, http.MethodPost
			}
			got, _ := askWith(t, s, method, path, "Bearer "+signJWTWithHeader(t, signer, header, claims))
			if got != tc.want {
				t.Fatalf("\n got %v\nwant %v", got, tc.want)
			}
		})
	}
}

// A service token is good if the key in its issuer's DID document made it. For
// an account that has moved here, that may not be the key this PDS holds yet.
func TestServiceTokenByTheKeyInTheDidDocument(t *testing.T) {
	s := newTestServer(t)
	account := s.createTestAccount(t, "moved.test")
	newKey, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc(account.Did, &identity.DidDoc{
		Id: account.Did,
		VerificationMethods: []identity.DidDocVerificationMethod{{
			Id: account.Did + "#atproto", Type: "Multikey", Controller: account.Did, PublicKeyMultibase: newKey.PublicKey().Multibase(),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	claims := legacyServiceClaims(s, account.Did, time.Now().Add(time.Minute))
	called, rec := runServiceTokenMiddleware(t, s, signJWT(t, newKey, "ES256", claims, nil))
	wantAccepted(t, called, rec)
}

// An issuer without a DID document is a bad token. One whose document could not
// be fetched may be a good one.
func TestServiceTokenIssuerResolution(t *testing.T) {
	status := http.StatusNotFound
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer plc.Close()
	key, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ plc, want int }{{404, 401}, {410, 401}, {503, 500}} {
		status = tc.plc
		s := newRoutedTestServer(t)
		account := s.createTestAccount(t, "alice.test")
		s.passport = identity.NewPassport(nil, identity.NewMemCache(10), identity.WithPlcURL(plc.URL))
		claims := legacyServiceClaims(s, account.Did, time.Now().Add(time.Minute))
		got, _ := askWith(t, s, "POST", uploadBlobPath, "Bearer "+signJWT(t, key, "ES256K", claims, nil))
		want := authAnswer{401, "AuthenticationRequired", "could not resolve iss did"}
		if tc.want == 500 {
			want = authAnswer{500, "InternalServerError", "Internal Server Error"}
		}
		if got != want {
			t.Errorf("a PLC directory that answers %d: got %v, want %v", tc.plc, got, want)
		}
	}
}

// Official OAuth clients go by the challenge: they retry with a nonce on
// use_dpop_nonce and refresh on invalid_token, if it came in WWW-Authenticate
// with a 401 (oauth-client's fetch-dpop.ts and oauth-session.ts).
func TestOauthResourceErrors(t *testing.T) {
	s := newRoutedTestServer(t)
	attachOauthProvider(t, s)
	account := s.createTestAccount(t, "alice.test")
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const access, expired = "a.valid.token", "an.expired.token"
	seedResourceGrant(t, s, account.Did, access, priv)
	seedResourceGrant(t, s, account.Did, expired, priv)
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := s.db.Exec(t.Context(), "UPDATE oauth_tokens SET expires_at = ? WHERE token = ?", nil, at, expired).Error; err != nil {
		t.Fatal(err)
	}

	proofBy := func(key *ecdsa.PrivateKey, token string, edit ...func(jwt.MapClaims)) string {
		return newTestDpopProofWithKey(t, s, http.MethodGet, "https://"+testHostname+getSessionPath, &token, key, edit...)
	}
	proof := func(token string) string { return proofBy(priv, token) }
	noNonce := func(claims jwt.MapClaims) { delete(claims, "nonce") }
	repo, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// what handle_oauth_token.go puts in one
	signer, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	revoked := signJWT(t, signer, "ES256", map[string]any{"sub": account.Did, "client_id": "http://localhost", "cnf": map[string]string{"jkt": "x"}}, nil)
	for _, tc := range []struct{ name, token, proof, code, message string }{
		{"no proof", access, "", "invalid_dpop_proof", "DPoP proof required"},
		{"unknown token", "not.a.token", proof("not.a.token"), "invalid_token", "Invalid token"},
		{"not even a JWT", "abc", proof("abc"), "invalid_token", "Malformed token"},
		{"expired", expired, proof(expired), "invalid_token", "Token expired at 2026-01-02T03:04:05.000Z"},
		{"another key", access, proofBy(other, access), "invalid_token", "Invalid DPoP key binding"},
		{"a password session's token", session.AccessToken, "", "invalid_token", `missing required "iss" claim`},
		{"a revoked OAuth token", revoked, "", "invalid_token", "Invalid token"},
		{"no nonce", access, proofBy(priv, access, noNonce), "use_dpop_nonce", "Authorization server requires nonce in DPoP proof"},
	} {
		got, h := askWith(t, s, "GET", getSessionPath, "DPoP "+tc.token, "DPoP", tc.proof)
		if want := (authAnswer{401, tc.code, tc.message}); got != want {
			t.Errorf("%s:\n got %v\nwant %v", tc.name, got, want)
		}
		challenge := `DPoP algs="RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES256K ES384 ES512", error="` + tc.code + `"`
		if !strings.Contains(tc.message, `"`) {
			challenge += `, error_description="` + tc.message + `"`
		}
		if h.Get("WWW-Authenticate") != challenge {
			t.Errorf("%s:\n got WWW-Authenticate %s\nwant %s", tc.name, h.Get("WWW-Authenticate"), challenge)
		}
		exposed := strings.ToLower(strings.Join(h.Values("Access-Control-Expose-Headers"), ","))
		if h.Get("DPoP-Nonce") == "" || !strings.Contains(exposed, "dpop-nonce") || !strings.Contains(exposed, "www-authenticate") {
			t.Errorf("%s: nonce %q, exposed headers %q", tc.name, h.Get("DPoP-Nonce"), exposed)
		}
	}
	if got, _ := askWith(t, s, "GET", getSessionPath, "dpop "+access, "DPoP", proof(access)); got.status != 200 {
		t.Errorf("scheme in lower case: %v", got)
	}
}

// TestSubscriptionByHTTP checks that a request for a subscription that does not
// ask for a websocket gets the same answers as one for a method the server does
// not have.
func TestSubscriptionByHTTP(t *testing.T) {
	s := newRoutedTestServer(t)
	account := s.createTestAccount(t, "alice.test")
	repo, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	missing := authAnswer{401, "AuthMissing", "Authentication Required"}
	for _, tc := range []struct {
		method, auth string
		want         authAnswer
	}{
		{"GET", "", missing},
		{"HEAD", "", missing},
		{"POST", "", missing},
		{"PUT", "", authAnswer{400, "InvalidRequest", "XRPC requests only supports GET and POST"}},
		// The proxy refuses the header below before it looks anything up.
		{"GET", "Bearer " + session.AccessToken, authAnswer{400, "InvalidRequest", "no service id specified in proxy header"}},
		{"POST", "Bearer " + session.AccessToken, authAnswer{400, "InvalidRequest", "no service id specified in proxy header"}},
	} {
		for _, name := range []string{"com.atproto.sync.subscribeRepos", "com.atproto.sync.noSuchMethod"} {
			got, _ := askWith(t, s, tc.method, "/xrpc/"+name, tc.auth, "atproto-proxy", "nonsense")
			if got != tc.want {
				t.Errorf("%s %s, signed in %t: %s, want %s", tc.method, name, tc.auth != "", got, tc.want)
			}
		}
	}
}

// Signing up is the one method that may carry a service token. As in the
// reference, its answers are kept out of shared caches unless the header can't
// be read at all.
func TestSignupAnswersArePrivate(t *testing.T) {
	s := newRoutedTestServer(t)
	for _, tc := range []struct {
		auth, message string
		private       bool
	}{
		{"", "", true},
		{"Bearer ", "missing jwt", true},
		{"bearer a.b.c", "poorly formatted jwt", true},
		{"Basic YTpi", "Invalid authorization header", true},
		{"Token x", "Unsupported authorization type: Token", false},
	} {
		got, h := askWith(t, s, "POST", "/xrpc/"+createAccountNSID, tc.auth)
		private := h.Get("Cache-Control") == "private" && strings.Contains(strings.Join(h.Values("Vary"), ","), "Authorization")
		if private != tc.private || tc.message != "" && got.Message != tc.message {
			t.Errorf("%q: %v, private %t, want %q, private %t", tc.auth, got, private, tc.message, tc.private)
		}
	}
}

// Space methods take a session, a space credential or a service token. What they
// answer is as private as any other answer to a caller.
func TestSpaceAnswersArePrivate(t *testing.T) {
	s := newRoutedTestServer(t)
	const query = "?space=at:space/did:plc:ewvi7nxzyoun6zhxrhs64oiz/com.example.room/self"
	for _, tc := range []struct {
		method, name, auth string
		want               authAnswer
		private            bool
	}{
		{"GET", "getRepo", "", authAnswer{401, "AuthMissing", "Authentication Required"}, true},
		{"GET", "getRepo", "Atproto-Space-Credential a.b.c", authAnswer{401, "BadJwt", ""}, true},
		{"GET", "getRepo", "atproto-space-credential ", authAnswer{401, "MissingJwt", "missing space credential"}, true},
		{"GET", "getRepo", "Atproto-Space-Credential", authAnswer{400, "InvalidToken", "Malformed authorization header"}, false},
		{"GET", "getRepo", "Atproto-Space a.b.c", authAnswer{400, "InvalidToken", "Unsupported authorization type: Atproto-Space"}, false},
		{"GET", "listWriters", "", authAnswer{401, "MissingJwt", "missing space credential"}, true},
		{"POST", "notifyRepoUpdate", "", authAnswer{401, "MissingJwt", "missing jwt"}, true},
		{"POST", "notifyRepoUpdate", "Bearer a b", authAnswer{400, "InvalidToken", "Malformed authorization header"}, true},
		{"POST", "notifyCredentialsRevoked", "DPoP x", authAnswer{401, "MissingJwt", "missing jwt"}, true},
	} {
		target := "/xrpc/com.atproto.space." + tc.name
		if tc.method == "GET" {
			target += query + "&repo=did:plc:ewvi7nxzyoun6zhxrhs64oiz"
		}
		got, h := askWith(t, s, tc.method, target, tc.auth)
		if tc.want.Message == "" {
			got.Message = ""
		}
		private := h.Get("Cache-Control") == "private" && strings.Contains(strings.Join(h.Values("Vary"), ","), "Authorization")
		if got != tc.want || private != tc.private {
			t.Errorf("%s with %q: %v, private %t, want %v, private %t", tc.name, tc.auth, got, private, tc.want, tc.private)
		}
	}
}
