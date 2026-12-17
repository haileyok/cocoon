package server

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/oauth"
	"github.com/haileyok/cocoon/oauth/provider"
)

// assertDenied checks that the browser was sent back to the client with
// access_denied and description.
func assertDenied(t *testing.T, w *httptest.ResponseRecorder, description string) {
	t.Helper()
	assertAuthorizeError(t, w, "access_denied", description)
}

func assertAuthorizeError(t *testing.T, w *httptest.ResponseRecorder, code, description string) {
	t.Helper()
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	if w.Code != 303 || !loc.IsAbs() || q.Get("error") != code || q.Get("error_description") != description || q.Has("code") {
		t.Errorf("got %d %s %.300s\nwant a redirect to the client with %s: %s", w.Code, loc, w.Body.String(), code, description)
	}
}

func authorizePath(clientID, requestID string) string {
	return "/oauth/authorize?" + url.Values{"client_id": {clientID}, "request_uri": {oauth.EncodeRequestUri(requestID)}}.Encode()
}

// Once the request is known, the client hears why it can't go on, as from the
// reference. Until it signs the user in, it may wait for an answer.
func TestAuthorizeTellsClientWhyItRefuses(t *testing.T) {
	const clientID = "https://app.example/client-metadata.json"
	for _, tt := range []struct {
		name, clientID string
		edit           func(*provider.OauthAuthorizationRequest)
		want           string
		kept           int64
	}{
		// A code may be on its way to the client, so this one stays.
		{"used", clientID, func(r *provider.OauthAuthorizationRequest) { r.Sub, r.Code = strPtr("did:plc:x"), strPtr("cod-x") }, "This request was already authorized", 1},
		{"expired", clientID, func(r *provider.OauthAuthorizationRequest) { r.ExpiresAt = time.Now().Add(-time.Second) }, "This request has expired", 0},
		{"another client", "http://localhost", func(*provider.OauthAuthorizationRequest) {}, "This request was initiated for another client", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, _, cookie := manageServer(t)
			attachOauthProvider(t, s)
			insertAuthRequest(t, s, "req-1", tt.edit)
			assertDenied(t, browserDo(s, cookie, "GET", authorizePath(tt.clientID, "req-1"), nil), tt.want)
			if n := countAuthRequests(t, s); n != tt.kept {
				t.Errorf("%d requests left, want %d", n, tt.kept)
			}
		})
	}
}

// Only the browser that opened a request first can answer it.
func TestAuthorizeBindsRequestToBrowser(t *testing.T) {
	s, acct, session := manageServer(t)
	attachOauthProvider(t, s)
	const clientID = "http://localhost"
	path := authorizePath(clientID, "req-1")
	// do sends a request from the browser that holds device, if any.
	do := func(device *http.Cookie, method, path string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://"+testHostname+path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://"+testHostname)
		r.AddCookie(session)
		if device != nil {
			r.AddCookie(device)
		}
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w
	}
	open := func() *http.Cookie {
		t.Helper()
		for _, req := range []string{"req-1", "req-2"} {
			insertAuthRequest(t, s, req, func(r *provider.OauthAuthorizationRequest) { r.ClientId = clientID })
		}
		w := do(nil, "GET", path, nil)
		for _, c := range w.Result().Cookies() {
			if c.Name == oauthDeviceCookie && w.Code == 200 {
				if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
					t.Errorf("cookie is %s", c)
				}
				return c
			}
		}
		t.Fatalf("no device cookie: %d %v %s", w.Code, w.Header(), w.Body.String())
		return nil
	}
	accept := url.Values{"request_uri": {oauth.EncodeRequestUri("req-1")}, "did": {acct.Did}, "accept_or_reject": {"accept"}}

	device := open()
	// The browser keeps its id for other requests.
	if w := do(device, "GET", authorizePath(clientID, "req-2"), nil); w.Code != 200 || strings.Contains(strings.Join(w.Header().Values("Set-Cookie"), ""), oauthDeviceCookie) {
		t.Errorf("second request: %d %v", w.Code, w.Header())
	}
	if w := do(device, "GET", path, nil); w.Code != 200 {
		t.Errorf("reload: %d %s", w.Code, w.Body.String())
	}
	if w := do(device, "POST", "/oauth/authorize", accept); w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "code=") {
		t.Errorf("accept: %d %v", w.Code, w.Header())
	}

	other := &http.Cookie{Name: oauthDeviceCookie, Value: oauth.GenerateDeviceId()}
	for name, try := range map[string]func() *httptest.ResponseRecorder{
		"opened by another browser":                func() *httptest.ResponseRecorder { return do(other, "GET", path, nil) },
		"opened by a browser without a cookie":     func() *httptest.ResponseRecorder { return do(nil, "GET", path, nil) },
		"accepted in another browser":              func() *httptest.ResponseRecorder { return do(other, "POST", "/oauth/authorize", accept) },
		"accepted in a browser without the cookie": func() *httptest.ResponseRecorder { return do(nil, "POST", "/oauth/authorize", accept) },
	} {
		t.Run(name, func(t *testing.T) {
			if err := s.db.Exec(t.Context(), "DELETE FROM oauth_authorization_requests", nil).Error; err != nil {
				t.Fatal(err)
			}
			open()
			assertDenied(t, try(), "This request was initiated from another device")
			if n := countAuthRequests(t, s); n != 1 {
				t.Errorf("%d requests left, want only req-2", n)
			}
		})
	}
}

// prompt says which page the user sees first, or that they must see none.
func TestAuthorizePrompt(t *testing.T) {
	s, acct, cookie := manageServer(t)
	attachOauthProvider(t, s)
	other := s.createTestAccount(t, "second.pds.test")
	const clientID = "http://localhost"
	for _, tt := range []struct {
		name, prompt, hint string
		public, signedOut  bool
		// page is the title of the page shown, or the error the client gets.
		page                string
		offersSignedIn      bool
		errCode, errMessage string
	}{
		{name: "login", prompt: "login", page: "Sign in"},
		{name: "login with hint", prompt: "login", hint: acct.Handle, page: "Sign in"},
		{name: "select_account", prompt: "select_account", page: "Sign in", offersSignedIn: true},
		{name: "select_account, public client", prompt: "select_account", public: true, page: "Sign in", offersSignedIn: true},
		{name: "select_account with hint", prompt: "select_account", hint: acct.Did, page: "Sign in", offersSignedIn: true},
		{name: "select_account with another's hint", prompt: "select_account", hint: other.Handle, page: "Sign in"},
		{name: "select_account, signed out", prompt: "select_account", signedOut: true, errCode: "account_selection_required", errMessage: "Account selection required"},
		{name: "select_account, public client, signed out", prompt: "select_account", public: true, signedOut: true, page: "Sign in"},
		{name: "create", prompt: "create", page: "Sign in", offersSignedIn: true},
		{name: "consent", prompt: "consent", page: "Allow"},
		{name: "none given", page: "Allow"},
		{name: "none", prompt: "none", errCode: "login_required", errMessage: "Login is required"},
		{name: "none with hint", prompt: "none", hint: acct.Handle, errCode: "consent_required", errMessage: "User consent required"},
		{name: "none with another's hint", prompt: "none", hint: other.Did, errCode: "login_required", errMessage: "Login is required"},
		{name: "none, signed out", prompt: "none", hint: acct.Handle, signedOut: true, errCode: "login_required", errMessage: "Login is required"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			insertAuthRequest(t, s, tt.name, func(r *provider.OauthAuthorizationRequest) {
				r.ClientId, r.ClientAuth.Method = clientID, "private_key_jwt"
				if tt.public {
					r.ClientAuth.Method = "none"
				}
				if tt.prompt != "" {
					r.Parameters.Prompt = &tt.prompt
				}
				if tt.hint != "" {
					r.Parameters.LoginHint = &tt.hint
				}
			})
			browser := cookie
			if tt.signedOut {
				browser = nil
			}
			w := browserDo(s, browser, "GET", authorizePath(clientID, tt.name), nil)
			if tt.errCode != "" {
				assertAuthorizeError(t, w, tt.errCode, tt.errMessage)
				return
			}
			body := w.Body.String()
			if w.Code != 200 || !strings.Contains(body, "<title>"+tt.page) {
				t.Fatalf("%d %s %s", w.Code, w.Header().Get("Location"), body)
			}
			if tt.page == "Sign in" && strings.Contains(body, acct.Did) != tt.offersSignedIn {
				t.Errorf("offers the signed-in account: %t, want %t", !tt.offersSignedIn, tt.offersSignedIn)
			}
			if tt.hint != "" && !strings.Contains(body, `value="`+tt.hint+`"`) {
				t.Errorf("the form isn't filled in with %s", tt.hint)
			}
		})
	}
}

// After the user has signed in as a prompt asks, they get the consent page.
func TestAuthorizePromptEndsInConsent(t *testing.T) {
	s, acct, cookie := manageServer(t)
	attachOauthProvider(t, s)
	insertAuthRequest(t, s, "req-1", func(r *provider.OauthAuthorizationRequest) {
		r.ClientId, r.Parameters.Prompt = "http://localhost", strPtr("login")
	})
	w := browserDo(s, cookie, "GET", authorizePath("http://localhost", "req-1"), nil)
	device := w.Result().Cookies()[0]
	query := queryParamsField.FindStringSubmatch(w.Body.String())
	if query == nil {
		t.Fatalf("no sign-in form: %d %s", w.Code, w.Body.String())
	}
	w = sameOriginPost(s, cookie, "/account/signin", url.Values{"username": {acct.Handle}, "password": {acct.Password}, "query_params": {html.UnescapeString(query[1])}})
	if w.Code != 303 {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body.String())
	}
	r := httptest.NewRequest("GET", w.Header().Get("Location"), nil)
	r.AddCookie(sessionCookieFrom(s, w, cookie))
	r.AddCookie(device)
	w = httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<title>Allow") {
		t.Errorf("after signing in: %d %s", w.Code, w.Body.String())
	}
}

// As on the reference, a deactivated account can't sign in to apps.
func TestAuthorizeRefusesDeactivatedAccount(t *testing.T) {
	s, acct, cookie := manageServer(t)
	if err := s.db.Exec(t.Context(), "UPDATE repos SET deactivated = ? WHERE did = ?", nil, true, acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	insertAuthRequest(t, s, "req-1")
	w := sameOriginPost(s, cookie, "/oauth/authorize", url.Values{"request_uri": {oauth.EncodeRequestUri("req-1")}, "did": {acct.Did}, "accept_or_reject": {"accept"}})
	assertDenied(t, w, "This account has been deactivated")
	if n := countAuthRequests(t, s); n != 0 {
		t.Error("the refused request was kept")
	}
}

// What can't be reported to a client gets a page for the user. Errors in it
// must not come from the database or the network.
func TestAuthorizeErrorPages(t *testing.T) {
	s, _, cookie := manageServer(t)
	attachOauthProvider(t, s)
	insertAuthRequest(t, s, "bad-client", func(r *provider.OauthAuthorizationRequest) { r.ClientId = "http://127.0.0.1:1/nope" })
	for _, tt := range []struct {
		name, path string
		want       string
	}{
		{"unknown", authorizePath("http://localhost", "req-unknown"), "Sign-in request not found"},
		{"malformed", "/oauth/authorize?client_id=x&request_uri=zzz", "Sign-in request not found"},
		{"no client_id", "/oauth/authorize?request_uri=" + oauth.EncodeRequestUri("req-unknown"), "Sign-in request incomplete"},
		{"client can't be fetched", authorizePath("http://127.0.0.1:1/nope", "bad-client"), "Can&#39;t identify the app"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := browserDo(s, cookie, "GET", tt.path, nil)
			assertErrorPage(t, w, 400, tt.want)
		})
	}
	form := url.Values{"request_uri": {oauth.EncodeRequestUri("req-unknown")}, "accept_or_reject": {"accept"}}
	assertErrorPage(t, sameOriginPost(s, cookie, "/oauth/authorize", form), 400, "Sign-in request not found")
	form.Set("request_uri", "zzz")
	assertErrorPage(t, sameOriginPost(s, cookie, "/oauth/authorize", form), 400, "Sign-in request not found")

	if err := s.db.Exec(t.Context(), "DROP TABLE oauth_authorization_requests", nil).Error; err != nil {
		t.Fatal(err)
	}
	assertErrorPage(t, browserDo(s, cookie, "GET", authorizePath("http://localhost", "req-1"), nil), 500, "Something went wrong")
	form.Set("request_uri", oauth.EncodeRequestUri("req-1"))
	assertErrorPage(t, sameOriginPost(s, cookie, "/oauth/authorize", form), 500, "Something went wrong")
}

func assertErrorPage(t *testing.T, w *httptest.ResponseRecorder, status int, title string) {
	t.Helper()
	body := w.Body.String()
	if w.Code != status || !strings.Contains(body, "<title>"+title+"</title>") {
		t.Errorf("got %d %s\nwant %d %s", w.Code, body, status, title)
	}
	for _, leak := range []string{"no such table", "oauth_authorization_requests", "dial", "connect"} {
		if strings.Contains(body, leak) {
			t.Errorf("the page says %q: %s", leak, body)
		}
	}
}

// The client chooses both its name and the prompt, so the page that asks for a
// password because of a prompt has to say whose client it really is.
func TestAuthorizePromptShowsTheClientsHost(t *testing.T) {
	s, _, cookie := manageServer(t)
	attachOauthProvider(t, s)
	var origin string
	origin = serveClientDocs(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"client_id":"%[1]s/c.json","client_name":"Bank of Everything","redirect_uris":["%[1]s/cb"],"scope":"atproto",
			"token_endpoint_auth_method":"none","dpop_bound_access_tokens":true}`, origin)
	}))
	for _, prompt := range accountPrompts {
		insertAuthRequest(t, s, prompt, func(r *provider.OauthAuthorizationRequest) {
			r.ClientId, r.Parameters.Prompt = origin+"/c.json", &prompt
		})
		w := browserDo(s, cookie, "GET", authorizePath(origin+"/c.json", prompt), nil)
		_, card, _ := strings.Cut(w.Body.String(), `<div class="auth-head">`)
		card, _, _ = strings.Cut(card, "</div>")
		if host := strings.TrimPrefix(origin, "https://"); w.Code != 200 || !strings.Contains(card, "Bank of Everything") || !strings.Contains(card, host) {
			t.Errorf("prompt=%s: %d, the page doesn't show %s:\n%s", prompt, w.Code, host, card)
		}
	}
}
