package server

import (
	"html"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/sessions"
	"github.com/haileyok/cocoon/internal/totp"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth"
	"github.com/haileyok/cocoon/oauth/provider"
)

// testBrowser keeps cookies by path and lifetime, as a browser does.
type testBrowser struct {
	t   *testing.T
	s   *Server
	jar http.CookieJar
}

var testBrowserURL = url.URL{Scheme: "https", Host: "example.com"}

func newTestBrowser(t *testing.T, s *Server) *testBrowser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &testBrowser{t: t, s: s, jar: jar}
}

type testPage struct {
	status   int
	location string // where the browser was sent last
	body     string
}

// do opens a page, or posts a form, and follows redirects within the server.
func (b *testBrowser) do(method, path string, form url.Values) testPage {
	b.t.Helper()
	last := ""
	for range 10 {
		u, err := testBrowserURL.Parse(path)
		if err != nil {
			b.t.Fatal(err)
		}
		r := httptest.NewRequest(method, u.String(), strings.NewReader(form.Encode()))
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", testBrowserURL.String())
		}
		for _, c := range b.jar.Cookies(u) {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		b.s.echo.ServeHTTP(w, r)
		b.jar.SetCookies(u, w.Result().Cookies())
		next := w.Header().Get("Location")
		if next == "" || !strings.HasPrefix(next, "/") {
			if next != "" {
				last = next
			}
			return testPage{w.Code, last, w.Body.String()}
		}
		method, path, form, last = "GET", next, nil, next
	}
	b.t.Fatalf("redirected for ever, last to %s", path)
	return testPage{}
}

func (b *testBrowser) get(path string) testPage { b.t.Helper(); return b.do("GET", path, nil) }

func (b *testBrowser) post(path string, form url.Values) testPage {
	b.t.Helper()
	return b.do("POST", path, form)
}

// signIn fills in the sign-in form of page.
func (b *testBrowser) signIn(page testPage, username, password string) testPage {
	b.t.Helper()
	query := queryParamsField.FindStringSubmatch(page.body)
	if query == nil {
		b.t.Fatalf("no sign-in form: %d %s", page.status, page.body)
	}
	return b.post("/account/signin", url.Values{"username": {username}, "password": {password}, "query_params": {html.UnescapeString(query[1])}})
}

// accept sends the form of the consent page shown for who.
func (b *testBrowser) accept(requestID string, who *testAccount) testPage {
	b.t.Helper()
	return b.post("/oauth/authorize", url.Values{"request_uri": {oauth.EncodeRequestUri(requestID)}, "did": {who.Did}, "accept_or_reject": {"accept"}})
}

// editSession changes the browser's session as only the server can.
func (b *testBrowser) editSession(edit func(*sessions.Session)) {
	b.t.Helper()
	store := sessions.NewCookieStore([]byte("recovery-test-cookie-signing-key-32"))
	store.Options.Path = "/"
	r := httptest.NewRequest("GET", testBrowserURL.String(), nil)
	for _, c := range b.jar.Cookies(&testBrowserURL) {
		r.AddCookie(c)
	}
	sess, err := store.Get(r, b.s.config.SessionCookieKey)
	if err != nil || sess.IsNew {
		b.t.Fatalf("reading the session: new=%t, %v", sess.IsNew, err)
	}
	edit(sess)
	w := httptest.NewRecorder()
	if err := sess.Save(r, w); err != nil {
		b.t.Fatal(err)
	}
	b.jar.SetCookies(&testBrowserURL, w.Result().Cookies())
}

const promptLoginClient = "http://localhost"

// promptLogin is a browser with two accounts signed in, acct being the active
// one, in which an app asks for a new sign-in with prompt=login.
type promptLogin struct {
	*testBrowser
	acct, other *testAccount
	path        string // of the app's request, req-1
	secret      []byte // of acct's authenticator app, if it has one
}

func newPromptLogin(t *testing.T) *promptLogin {
	t.Helper()
	s, acct := recoveryServer(t)
	s.loadTemplates()
	attachOauthProvider(t, s)
	p := &promptLogin{newTestBrowser(t, s), acct, s.createTestAccount(t, "second.pds.test"), authorizePath(promptLoginClient, "req-1"), nil}
	for _, a := range []*testAccount{p.other, p.acct} {
		if page := p.post("/account/signin", url.Values{"username": {a.Handle}, "password": {a.Password}}); page.location != "/account" {
			t.Fatalf("signing in %s: %+v", a.Handle, page)
		}
	}
	return p
}

// request adds an app's request with prompt, made after the sign-ins so far.
func (p *promptLogin) request(id, prompt, loginHint string) {
	p.t.Helper()
	insertAuthRequest(p.t, p.s, id, func(r *provider.OauthAuthorizationRequest) {
		r.ClientId, r.ClientAuth.Method = promptLoginClient, "private_key_jwt"
		r.Parameters.Prompt = &prompt
		if loginHint != "" {
			r.Parameters.LoginHint = &loginHint
		}
	})
}

// switchTo posts the form of an older page, which offered who.
func (p *promptLogin) switchTo(who *testAccount) testPage {
	p.t.Helper()
	_, query, _ := strings.Cut(p.path, "?")
	return p.post("/account/switch", url.Values{"did": {who.Did}, "next": {"/oauth/authorize"}, "query_params": {query + "&prompted=1"}})
}

func (p *promptLogin) verify(code string) testPage {
	p.t.Helper()
	return p.post("/account/signin/verify", url.Values{"did": {p.acct.Did}, "token": {code}})
}

var restartLink = regexp.MustCompile(`href="(/account/signin\?[^"]*)"`)

// restart follows the link of the code page that starts the sign-in again.
func (p *promptLogin) restart(page testPage) testPage {
	p.t.Helper()
	p.offersNobody(page)
	link := restartLink.FindStringSubmatch(page.body)
	if link == nil {
		p.t.Fatalf("no link to start again: %s %s", page.location, page.body)
	}
	return p.get(html.UnescapeString(link[1]))
}

// usernameField may be filled in with the app's login_hint, which can be a DID.
var usernameField = regexp.MustCompile(`id="username"\s+value="[^"]*"`)

// The code page names the account whose password was just entered.
var codeFormDid = regexp.MustCompile(`(<form action="/account/signin/verify"[^>]*>\s*)<input type="hidden" name="did" value="[^"]*" />`)

// offersNobody checks that a page doesn't let the user go on as an account.
func (p *promptLogin) offersNobody(page testPage) {
	p.t.Helper()
	if page.status != 200 {
		p.t.Fatalf("got %d %s %s", page.status, page.location, page.body)
	}
	body := codeFormDid.ReplaceAllString(usernameField.ReplaceAllString(page.body, ""), "$1")
	for _, s := range []string{"<title>Allow", "Continue as", "/account/switch", p.acct.Did, p.other.Did} {
		if strings.Contains(body, s) {
			p.t.Errorf("the page %s has %q", page.location, s)
		}
	}
}

func (p *promptLogin) asksToSignIn(page testPage) {
	p.t.Helper()
	p.offersNobody(page)
	if !strings.Contains(page.body, "<title>Sign in") {
		p.t.Errorf("got %s %s, want the sign-in page", page.location, page.body)
	}
}

// consentsAs checks that the page asks for consent as who and offers no
// other account.
func (p *promptLogin) consentsAs(page testPage, who *testAccount) {
	p.t.Helper()
	if page.status != 200 || !strings.Contains(page.body, "<title>Allow") || !strings.Contains(page.body, `<div class="row-title">`+who.Handle) {
		p.t.Fatalf("got %d %s %s, want consent as %s", page.status, page.location, page.body, who.Handle)
	}
	for _, a := range []*testAccount{p.acct, p.other} {
		if a != who && (strings.Contains(page.body, a.Did) || strings.Contains(page.body, a.Handle)) {
			p.t.Errorf("the consent page for %s offers %s", who.Handle, a.Handle)
		}
	}
}

// finishesAs accepts and checks that the code is for who.
func (p *promptLogin) finishesAs(who *testAccount) {
	p.t.Helper()
	if page := p.accept("req-1", who); !strings.Contains(page.location, "code=") {
		p.t.Fatalf("accept: %d %s %s", page.status, page.location, page.body)
	}
	req, err := p.s.findAuthorizationRequest(p.t.Context(), oauth.EncodeRequestUri("req-1"))
	if err != nil || req.Sub == nil || *req.Sub != who.Did {
		p.t.Errorf("the code is for %v (%v), want %s", req.Sub, err, who.Did)
	}
}

// With prompt=login the user has to sign in again, whatever goes wrong on the
// way. Every page until then offers no account and accepting doesn't work, but
// signing in still finishes the request.
func TestPromptLoginNeedsNewSignin(t *testing.T) {
	byHandle := func(a *testAccount) string { return a.Handle }
	byDid := func(a *testAccount) string { return a.Did }
	for _, tt := range []struct {
		name string
		// hint is what the app's login_hint says about the account that the
		// user signs in to.
		hint         func(*testAccount) string
		inactive     bool // the user signs in to other, not to acct
		secondFactor bool // acct has an authenticator app
		// try ends on a page that must ask the user to sign in.
		try func(p *promptLogin) testPage
	}{
		{name: "first page", try: func(p *promptLogin) testPage { return p.get(p.path) }},
		{name: "reload", try: func(p *promptLogin) testPage { p.get(p.path); return p.get(p.path) }},
		{name: "address says the user was asked", try: func(p *promptLogin) testPage { return p.get(p.path + "&prompted=1") }},
		{name: "sign-in page opened directly", try: func(p *promptLogin) testPage {
			p.get(p.path)
			return p.get(strings.Replace(p.path, "/oauth/authorize", "/account/signin", 1))
		}},
		{name: "login_hint names the active account", hint: byHandle, try: func(p *promptLogin) testPage { return p.get(p.path + "&prompted=1") }},
		{name: "login_hint names another signed-in account", hint: byDid, inactive: true, try: func(p *promptLogin) testPage { return p.get(p.path + "&prompted=1") }},
		{name: "wrong password", try: func(p *promptLogin) testPage { return p.signIn(p.get(p.path), p.acct.Handle, "wrong") }},
		{name: "wrong password with login_hint", hint: byDid, inactive: true, try: func(p *promptLogin) testPage { return p.signIn(p.get(p.path), p.other.Handle, "wrong") }},
		{name: "unknown account", try: func(p *promptLogin) testPage { return p.signIn(p.get(p.path), "nobody.pds.test", "wrong") }},
		{name: "wrong password, then reload", try: func(p *promptLogin) testPage {
			return p.get(p.signIn(p.get(p.path), p.acct.Handle, "wrong").location)
		}},
		{name: "wrong password, then back", try: func(p *promptLogin) testPage {
			p.signIn(p.get(p.path), p.acct.Handle, "wrong")
			return p.get(p.path)
		}},
		{name: "password but no code, then back", secondFactor: true, try: func(p *promptLogin) testPage {
			p.offersNobody(p.signIn(p.get(p.path), p.acct.Handle, p.acct.Password))
			return p.get(p.path + "&prompted=1")
		}},
		{name: "wrong code", secondFactor: true, try: func(p *promptLogin) testPage {
			p.signIn(p.get(p.path), p.acct.Handle, p.acct.Password)
			return p.restart(p.verify("000000"))
		}},
		{name: "too many wrong codes", secondFactor: true, try: func(p *promptLogin) testPage {
			p.signIn(p.get(p.path), p.acct.Handle, p.acct.Password)
			var page testPage
			for range maxSecondFactorAttempts + 1 {
				page = p.verify("000000")
				p.offersNobody(page)
			}
			if !strings.Contains(page.body, "Too many incorrect codes") {
				p.t.Errorf("not locked: %s %s", page.location, page.body)
			}
			if err := p.s.db.Exec(p.t.Context(), "UPDATE repos SET two_factor_locked_until = NULL", nil).Error; err != nil {
				p.t.Fatal(err)
			}
			return page
		}},
		{name: "right code, too late", secondFactor: true, try: func(p *promptLogin) testPage {
			p.signIn(p.get(p.path), p.acct.Handle, p.acct.Password)
			p.editSession(func(sess *sessions.Session) {
				sess.Values[pendingSigninAtKey] = time.Now().Add(-pendingSigninLifetime - time.Minute).Unix()
			})
			page := p.verify(totp.Code(p.secret, time.Now()))
			if !strings.Contains(page.body, "timed out") {
				p.t.Errorf("not timed out: %s %s", page.location, page.body)
			}
			return page
		}},
		{name: "expired emailed code", try: func(p *promptLogin) testPage {
			expired := time.Now().Add(-time.Minute)
			p.s.setTwoFactor(p.t, p.acct.Did, "ABCDE-FGHIJ", expired)
			p.offersNobody(p.signIn(p.get(p.path), p.acct.Handle, p.acct.Password))
			p.s.setTwoFactor(p.t, p.acct.Did, "ABCDE-FGHIJ", expired) // signing in sent another
			page := p.verify("ABCDE-FGHIJ")
			if !strings.Contains(page.body, "That code has expired") {
				p.t.Errorf("not expired: %s %s", page.location, page.body)
			}
			if err := p.s.db.Exec(p.t.Context(), "UPDATE repos SET two_factor_type = ?", nil, models.TwoFactorTypeNone).Error; err != nil {
				p.t.Fatal(err)
			}
			return p.restart(page)
		}},
		{name: "switched to a signed-in account", try: func(p *promptLogin) testPage { p.get(p.path); return p.switchTo(p.other) }},
		{name: "signed out of one account", try: func(p *promptLogin) testPage {
			p.get(p.path)
			_, query, _ := strings.Cut(p.path, "?")
			return p.post("/account/signout?"+query+"&prompted=1", url.Values{"did": {p.acct.Did}})
		}},
		{name: "signed in to another app", try: func(p *promptLogin) testPage {
			p.get(p.path)
			p.request("req-2", "login", "")
			p.consentsAs(p.signIn(p.get(authorizePath(promptLoginClient, "req-2")), p.acct.Handle, p.acct.Password), p.acct)
			return p.get(p.path + "&prompted=1")
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := newPromptLogin(t)
			p.t = t
			who, hint := p.acct, ""
			if tt.inactive {
				who = p.other
			}
			if tt.hint != nil {
				hint = tt.hint(who)
			}
			if tt.secondFactor {
				p.secret = addTestTOTP(t, p.s, p.acct.Did)
			}
			p.request("req-1", "login", hint)

			p.asksToSignIn(tt.try(p))

			page := p.accept("req-1", who)
			if strings.Contains(page.location, "code=") {
				t.Fatalf("accepted without a new sign-in: %s", page.location)
			}
			p.asksToSignIn(page)

			page = p.signIn(page, who.Handle, who.Password)
			if tt.secondFactor {
				page = p.verify(totp.Code(p.secret, time.Now()))
			}
			p.consentsAs(page, who)
			p.consentsAs(p.get(p.path), who) // reloaded, or opened again
			p.finishesAs(who)
		})
	}
}

// Signing in to one account for a request doesn't let the user finish it as
// another that was signed in before.
func TestPromptLoginAfterSigninToAnotherAccount(t *testing.T) {
	p := newPromptLogin(t)
	p.request("req-1", "login", "")
	p.consentsAs(p.signIn(p.get(p.path), p.other.Handle, p.other.Password), p.other)

	for name, page := range map[string]testPage{
		"after switching": p.switchTo(p.acct),
		"accepting":       p.accept("req-1", p.acct),
	} {
		if strings.Contains(page.location, "code=") || !strings.Contains(page.body, "<title>Sign in") || strings.Contains(page.body, p.acct.Did) {
			t.Errorf("%s: %s %s", name, page.location, page.body)
		}
	}

	// The account they did sign in to is still good.
	p.consentsAs(p.switchTo(p.other), p.other)
	p.finishesAs(p.other)
}

// A sign-in counts for the request that the user is then sent back to, also if
// the form names two.
func TestPromptLoginSigninNamesTwoRequests(t *testing.T) {
	p := newPromptLogin(t)
	p.request("req-1", "login", "")
	p.request("req-2", "login", "")
	query := url.Values{"client_id": {promptLoginClient}, "request_uri": {oauth.EncodeRequestUri("req-2"), oauth.EncodeRequestUri("req-1")}}
	p.consentsAs(p.post("/account/signin", url.Values{"username": {p.acct.Handle}, "password": {p.acct.Password}, "query_params": {query.Encode()}}), p.acct)
	p.asksToSignIn(p.accept("req-1", p.acct))
	if page := p.accept("req-2", p.acct); !strings.Contains(page.location, "code=") {
		t.Errorf("accepting the request signed in for: %+v", page)
	}
}

// A browser can put any request in the form. One that is too long for the
// session's cookie must not keep the user from signing in.
func TestSigninWithOverlongRequest(t *testing.T) {
	p := newPromptLogin(t)
	query := url.Values{"client_id": {promptLoginClient}, "request_uri": {oauth.EncodeRequestUri("req-" + strings.Repeat("a", 5000))}}
	page := p.post("/account/signin", url.Values{"username": {p.acct.Handle}, "password": {p.acct.Password}, "query_params": {query.Encode()}})
	if page.status != 400 || !strings.Contains(page.body, "Sign-in request not found") {
		t.Errorf("got %d %s, want to be signed in and told that there is no such request", page.status, page.body)
	}
}

// If the request can't be read, the sign-in page can't know that it asks for a
// new sign-in, so it must not offer an account either.
func TestPromptLoginUnreadableRequest(t *testing.T) {
	p := newPromptLogin(t)
	p.request("req-1", "login", "")
	if err := p.s.db.Exec(t.Context(), "DROP TABLE oauth_authorization_requests", nil).Error; err != nil {
		t.Fatal(err)
	}
	p.asksToSignIn(p.get(strings.Replace(p.path, "/oauth/authorize", "/account/signin", 1)))
}

// Other prompts let the user go on as an account that is signed in, also
// after a wrong password.
func TestOtherPromptsOfferSignedInAccounts(t *testing.T) {
	for _, prompt := range []string{"select_account", "create", "consent"} {
		t.Run(prompt, func(t *testing.T) {
			p := newPromptLogin(t)
			p.t = t
			p.request("req-1", prompt, "")
			p.get(p.path)
			page := p.get(strings.Replace(p.path, "/oauth/authorize", "/account/signin", 1))
			page = p.signIn(page, p.acct.Handle, "wrong")
			if !strings.Contains(page.body, "Continue as") || !strings.Contains(page.body, p.acct.Did) || !strings.Contains(page.body, p.other.Did) {
				t.Errorf("after a wrong password: %s %s", page.location, page.body)
			}
			if page = p.switchTo(p.other); !strings.Contains(page.body, "<title>Allow") || !strings.Contains(page.body, p.acct.Did) {
				t.Errorf("after switching: %s %s", page.location, page.body)
			}
			p.finishesAs(p.other)
		})
	}
}
