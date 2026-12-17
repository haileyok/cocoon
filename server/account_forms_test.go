package server

import (
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/totp"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
	"golang.org/x/net/html"
)

// pageForm is a form as a browser would send it, without its button.
type pageForm struct {
	action string
	fields url.Values
}

// formsIn returns the forms of a page.
func formsIn(t *testing.T, page testPage) []pageForm {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(page.body))
	if err != nil {
		t.Fatal(err)
	}
	attr := func(n *html.Node, name string) string {
		for _, a := range n.Attr {
			if a.Key == name {
				return a.Val
			}
		}
		return ""
	}
	var forms []pageForm
	for n := range doc.Descendants() {
		if n.Type != html.ElementNode || n.Data != "form" {
			continue
		}
		f := pageForm{attr(n, "action"), url.Values{}}
		for in := range n.Descendants() {
			if in.Type == html.ElementNode && in.Data == "input" && attr(in, "name") != "" {
				f.fields.Add(attr(in, "name"), attr(in, "value"))
			}
		}
		forms = append(forms, f)
	}
	return forms
}

// accountForms is a browser with two accounts signed in, acct being the active
// one. Both have the same password, so that a form for one works on the other.
type accountForms struct {
	*promptLogin
	otherSecret []byte // of other's authenticator app, if it has one
}

func newAccountForms(t *testing.T) *accountForms {
	p := &accountForms{promptLogin: newPromptLogin(t)}
	if p.acct.Password != p.other.Password {
		t.Fatal("the accounts' passwords differ")
	}
	for i, a := range []*testAccount{p.acct, p.other} {
		token := provider.OauthToken{ClientId: promptLoginClient, Sub: a.Did, Token: fmt.Sprint("token", i), RefreshToken: fmt.Sprint("refresh", i), ExpiresAt: time.Now().Add(time.Hour)}
		if err := p.s.db.Create(t.Context(), &token, nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// form returns the form of a page that posts to path and has the given field.
func (p *accountForms) form(page testPage, path, field string) pageForm {
	p.t.Helper()
	for _, f := range formsIn(p.t, page) {
		if action, _, _ := strings.Cut(f.action, "?"); action == path && (field == "" || f.fields.Has(field)) {
			return f
		}
	}
	p.t.Fatalf("no form for %s with %q: %d %s %s", path, field, page.status, page.location, page.body)
	return pageForm{}
}

func (p *accountForms) submit(f pageForm, filled url.Values) testPage {
	p.t.Helper()
	values := maps.Clone(f.fields)
	maps.Copy(values, filled)
	return p.post(f.action, values)
}

// otherCode is the second factor with which other can sign in now.
func (p *accountForms) otherCode() string {
	p.t.Helper()
	if p.otherSecret != nil {
		return totp.Code(p.otherSecret, time.Now())
	}
	var code string
	if err := p.s.db.Raw(p.t.Context(), "SELECT two_factor_code FROM repos WHERE did = ?", nil, p.other.Did).Scan(&code).Error; err != nil || code == "" {
		p.t.Fatalf("no emailed code: %v", err)
	}
	return code
}

func (p *accountForms) count(query string, args ...any) int {
	p.t.Helper()
	var n int
	if err := p.s.db.Raw(p.t.Context(), query, nil, args...).Scan(&n).Error; err != nil {
		p.t.Fatal(err)
	}
	return n
}

func (p *accountForms) exec(query string, args ...any) {
	p.t.Helper()
	if err := p.s.db.Exec(p.t.Context(), query, nil, args...).Error; err != nil {
		p.t.Fatal(err)
	}
}

// state is everything that a form on these pages can change.
func (p *accountForms) state() string {
	p.t.Helper()
	var b strings.Builder
	for _, q := range []string{
		"SELECT did, password, session_version, two_factor_type, two_factor_code, two_factor_failed_attempts, two_factor_locked_until FROM repos ORDER BY did",
		"SELECT id, did, name, last_step, last_counter, last_use, last_used_at FROM two_factor_credentials ORDER BY id",
		"SELECT did, code_hash, used_at FROM two_factor_backup_codes ORDER BY did, code_hash",
		"SELECT id, sub FROM oauth_tokens ORDER BY id",
		"SELECT request_id, sub, code, accepted FROM oauth_authorization_requests ORDER BY request_id",
	} {
		var rows []map[string]any
		if err := p.s.db.Raw(p.t.Context(), q, nil).Scan(&rows).Error; err != nil {
			p.t.Fatal(err)
		}
		fmt.Fprintln(&b, q, rows)
	}
	return b.String()
}

// changesOfAccount are the ways in which the account that a page was shown for
// stops being the active one, here in favour of p.other.
var changesOfAccount = []struct {
	name   string
	change func(p *accountForms)
}{
	{"switched in another tab", func(p *accountForms) {
		if page := p.post("/account/switch", url.Values{"did": {p.other.Did}}); page.status != 200 {
			p.t.Fatalf("switching: %+v", page)
		}
	}},
	{"signed in to another in another tab", func(p *accountForms) {
		page := p.post("/account/signin", url.Values{"username": {p.other.Handle}, "password": {p.other.Password}})
		if strings.Contains(page.body, "Two-factor") && page.location != "/account" {
			page = p.submit(p.form(page, "/account/signin/verify", "token"), url.Values{"token": {p.otherCode()}})
		}
		if !strings.Contains(page.body, `<span class="did">`+p.other.Did) {
			p.t.Fatalf("signing in: %+v", page)
		}
	}},
	// Only one tab is needed for this one.
	{"its session ended", func(p *accountForms) {
		p.exec("UPDATE repos SET session_version = session_version + 1 WHERE did = ?", p.acct.Did)
	}},
}

const outdatedPage = "That page was out of date"

// activeAccountForms are the forms that act on the active account.
var activeAccountForms = []struct {
	name, page, action, field string
	prepare                   func(p *accountForms)
	fill                      func(p *accountForms, f pageForm) url.Values
	// acted reports whether the form did its work for an account.
	acted func(p *accountForms, did string) bool
}{
	{
		name: "consent", page: authorizePath(promptLoginClient, "req-1"), action: "/oauth/authorize",
		fill: func(*accountForms, pageForm) url.Values { return url.Values{"accept_or_reject": {"accept"}} },
		acted: func(p *accountForms, did string) bool {
			return p.count("SELECT COUNT(*) FROM oauth_authorization_requests WHERE sub = ?", did) == 1
		},
	},
	{name: "sign out one session of an app", page: "/account", action: "/account/revoke", field: "id", acted: signedOutApp},
	{name: "sign out an app everywhere", page: "/account", action: "/account/revoke", field: "client_id", acted: signedOutApp},
	{
		name: "remove a second factor", page: "/account/2fa", action: "/account/2fa/remove", prepare: giveBothTOTP, fill: passwordAndCode,
		acted: func(p *accountForms, did string) bool { return secondFactors(p, did) == 0 },
	},
	{
		name: "new backup codes", page: "/account/2fa", action: "/account/2fa/backup-codes", prepare: giveBothTOTP, fill: passwordAndCode,
		acted: func(p *accountForms, did string) bool {
			return p.count("SELECT COUNT(*) FROM two_factor_backup_codes WHERE did = ?", did) > 0
		},
	},
	{
		name: "add an authenticator app", page: "/account/2fa/totp", action: "/account/2fa/totp",
		fill: func(p *accountForms, f pageForm) url.Values {
			secret, err := totp.DecodeSecret(f.fields.Get("secret"))
			if err != nil {
				p.t.Fatal(err)
			}
			return url.Values{"password": {p.acct.Password}, "code": {totp.Code(secret, time.Now())}}
		},
		acted: func(p *accountForms, did string) bool { return secondFactors(p, did) == 1 },
	},
	{
		name: "add a programmed YubiKey", page: "/account/2fa/yubikey", action: "/account/2fa/yubikey", field: "aes_key",
		fill: func(p *accountForms, _ pageForm) url.Values {
			return url.Values{"password": {p.acct.Password}, "aes_key": {hex.EncodeToString(testYubiKey)}, "otp": {yubiOTP(p.t, 2, 0)}}
		},
		acted: func(p *accountForms, did string) bool { return secondFactors(p, did) == 1 },
	},
	{
		name: "add a factory YubiKey", page: "/account/2fa/yubikey", action: "/account/2fa/yubikey",
		prepare: func(p *accountForms) { withYubiCloud(p.t, p.s) },
		fill: func(p *accountForms, _ pageForm) url.Values {
			return url.Values{"password": {p.acct.Password}, "otp": {factoryOTP(p.t, factoryPublicID, 1)}}
		},
		acted: func(p *accountForms, did string) bool { return secondFactors(p, did) == 1 },
	},
	{name: "email a code, from the authenticator page", page: "/account/2fa/totp", action: "/account/2fa/email-code", prepare: emailBoth, acted: emailedCode},
	{name: "email a code, from the YubiKey page", page: "/account/2fa/yubikey", action: "/account/2fa/email-code", prepare: emailBoth, acted: emailedCode},
}

func signedOutApp(p *accountForms, did string) bool {
	return p.count("SELECT COUNT(*) FROM oauth_tokens WHERE sub = ?", did) == 0
}

func secondFactors(p *accountForms, did string) int {
	return p.count("SELECT COUNT(*) FROM two_factor_credentials WHERE did = ?", did)
}

func emailedCode(p *accountForms, did string) bool {
	return p.count("SELECT COUNT(*) FROM repos WHERE did = ? AND two_factor_code IS NOT NULL", did) == 1
}

func giveBothTOTP(p *accountForms) {
	p.secret = addTestTOTP(p.t, p.s, p.acct.Did)
	p.otherSecret = addTestTOTP(p.t, p.s, p.other.Did)
}

func emailBoth(p *accountForms) {
	p.exec("UPDATE repos SET two_factor_type = ?", models.TwoFactorTypeEmail)
}

func passwordAndCode(p *accountForms, _ pageForm) url.Values {
	return url.Values{"password": {p.acct.Password}, "current_code": {totp.Code(p.secret, time.Now())}}
}

// A form does what it says for the account that its page was shown for, or
// nothing at all if another has become the active one.
func TestFormsActOnTheAccountShown(t *testing.T) {
	for _, tt := range activeAccountForms {
		// open is the first tab: acct's page with its form filled in.
		open := func(t *testing.T) (*accountForms, pageForm, url.Values) {
			p := newAccountForms(t)
			if tt.prepare != nil {
				tt.prepare(p)
			}
			p.request("req-1", "consent", "")
			f := p.form(p.get(tt.page), tt.action, tt.field)
			filled := url.Values{}
			if tt.fill != nil {
				filled = tt.fill(p, f)
			}
			return p, f, filled
		}
		refused := func(p *accountForms, before string, page testPage, active *testAccount) {
			p.t.Helper()
			if after := p.state(); after != before {
				p.t.Errorf("it changed\n%s\nto\n%s", before, after)
			}
			if page.status != 200 || !strings.Contains(page.body, outdatedPage) || !strings.Contains(page.body, "using "+active.Handle+" now") {
				p.t.Errorf("got %d %s %s, want to be told that %s is active", page.status, page.location, page.body, active.Handle)
			}
		}

		t.Run(tt.name+"/one tab", func(t *testing.T) {
			p, f, filled := open(t)
			page := p.submit(f, filled)
			if !tt.acted(p, p.acct.Did) || tt.acted(p, p.other.Did) {
				t.Errorf("for %s: %t, for %s: %t, want only the first; %+v", p.acct.Handle, tt.acted(p, p.acct.Did), p.other.Handle, tt.acted(p, p.other.Did), page)
			}
		})
		for _, c := range changesOfAccount {
			t.Run(tt.name+"/"+c.name, func(t *testing.T) {
				p, f, filled := open(t)
				c.change(p)
				before := p.state()
				refused(p, before, p.submit(f, filled), p.other)
			})
		}
		// As from a page opened before forms named their account.
		t.Run(tt.name+"/names no account", func(t *testing.T) {
			p, f, filled := open(t)
			f.fields.Del("did")
			before := p.state()
			refused(p, before, p.submit(f, filled), p.acct)
		})
	}
}

// When the consent form is refused, the consent page comes back for the
// account that is active now, and works for it.
func TestConsentComesBackForTheActiveAccount(t *testing.T) {
	accept := url.Values{"accept_or_reject": {"accept"}}
	for _, prompt := range []string{"consent", "select_account", "create"} {
		for _, c := range changesOfAccount {
			t.Run(prompt+"/"+c.name, func(t *testing.T) {
				p := newAccountForms(t)
				p.request("req-1", prompt, "")
				f := p.form(p.get(p.path+"&prompted=1"), "/oauth/authorize", "")
				c.change(p)
				page := p.submit(f, accept)
				if !strings.Contains(page.body, "<title>Allow") || !strings.Contains(page.body, `<div class="row-title">`+p.other.Handle) {
					t.Fatalf("got %d %s %s, want the consent page for %s", page.status, page.location, page.body, p.other.Handle)
				}
				if again := p.get(p.path + "&prompted=1"); strings.Contains(again.body, outdatedPage) {
					t.Error("the message is still there after a reload")
				}
				p.submit(p.form(page, "/oauth/authorize", ""), accept)
				if !activeAccountForms[0].acted(p, p.other.Did) {
					t.Error("accepting the new page did nothing")
				}
			})
		}
	}

	t.Run("login_hint names the first account", func(t *testing.T) {
		p := newAccountForms(t)
		p.request("req-1", "consent", p.acct.Handle)
		f := p.form(p.get(p.path), "/oauth/authorize", "")
		p.post("/account/switch", url.Values{"did": {p.other.Did}})
		// Only the account that the app named will do, so it's active again.
		page := p.submit(f, accept)
		if activeAccountForms[0].acted(p, p.other.Did) || !strings.Contains(page.body, `<div class="row-title">`+p.acct.Handle) {
			t.Errorf("got %d %s %s, want the consent page for %s", page.status, page.location, page.body, p.acct.Handle)
		}
	})

	t.Run("login, signed in to both for this request", func(t *testing.T) {
		p := newAccountForms(t)
		p.request("req-1", "login", "")
		f := p.form(p.signIn(p.get(p.path), p.acct.Handle, p.acct.Password), "/oauth/authorize", "")
		p.signIn(p.get(strings.Replace(p.path, "/oauth/authorize", "/account/signin", 1)), p.other.Handle, p.other.Password)
		page := p.submit(f, accept)
		p.consentsAs(page, p.other)
		p.submit(p.form(page, "/oauth/authorize", ""), accept)
		if !activeAccountForms[0].acted(p, p.other.Did) {
			t.Error("accepting the new page did nothing")
		}
	})
}

// Denying commits no account to anything, so it works whoever is active.
func TestDenyFromAnOutdatedPage(t *testing.T) {
	for _, c := range append(changesOfAccount, struct {
		name   string
		change func(p *accountForms)
	}{"signed out of both", func(p *accountForms) {
		p.exec("UPDATE repos SET session_version = session_version + 1")
	}}) {
		t.Run(c.name, func(t *testing.T) {
			p := newAccountForms(t)
			p.request("req-1", "consent", "")
			f := p.form(p.get(p.path), "/oauth/authorize", "")
			c.change(p)
			page := p.submit(f, url.Values{"accept_or_reject": {"reject"}})
			if !strings.HasPrefix(page.location, "https://app.example/callback?") || !strings.Contains(page.location, "error=access_denied") {
				t.Errorf("got %+v, want the app to hear that access was denied", page)
			}
			if n := p.count("SELECT COUNT(*) FROM oauth_authorization_requests"); n != 0 {
				t.Error("the denied request is still there")
			}
		})
	}
}

// "Sign out of" names an account, and signs out that one whoever is active.
func TestSignoutSignsOutTheAccountNamed(t *testing.T) {
	signedIn := func(p *accountForms) (active string, all []string) {
		p.t.Helper()
		page := p.get("/account")
		for _, a := range []*testAccount{p.acct, p.other} {
			if strings.Contains(page.body, `<span class="did">`+a.Did) {
				active = a.Handle
			}
			if strings.Contains(page.body, a.Did) {
				all = append(all, a.Handle)
			}
		}
		return active, all
	}
	for _, from := range []struct{ name, page string }{{"account page", "/account"}, {"consent page", authorizePath(promptLoginClient, "req-1")}} {
		open := func(t *testing.T) (*accountForms, pageForm) {
			p := newAccountForms(t)
			p.request("req-1", "consent", "")
			return p, p.form(p.get(from.page), "/account/signout", "")
		}
		for _, c := range append(changesOfAccount, struct {
			name   string
			change func(p *accountForms)
		}{"one tab", func(*accountForms) {}}) {
			t.Run(from.name+"/"+c.name, func(t *testing.T) {
				p, f := open(t)
				c.change(p)
				p.submit(f, nil)
				if active, all := signedIn(p); active != p.other.Handle || !slices.Equal(all, []string{p.other.Handle}) {
					t.Errorf("signed in: %v, active %q, want only %s", all, active, p.other.Handle)
				}
			})
		}
		t.Run(from.name+"/names no account", func(t *testing.T) {
			p, f := open(t)
			f.fields.Del("did")
			p.submit(f, nil)
			if active, all := signedIn(p); active != p.acct.Handle || len(all) != 2 {
				t.Errorf("signed in: %v, active %q, want both and %s", all, active, p.acct.Handle)
			}
		})
	}
}

// A browser has one sign-in waiting for a code. A code page from an older one
// must not try its code on, or send a code to, the account of the newer one.
func TestSigninCodeIsForTheAccountShown(t *testing.T) {
	const verify = "/account/signin/verify"
	for _, tt := range []struct {
		name    string
		prepare func(p *accountForms)
		// form picks the form to send from the code page.
		form func(forms []pageForm) pageForm
	}{
		{"code", giveBothTOTP, func(f []pageForm) pageForm { return f[0] }},
		{"email me a new code", emailBoth, func(f []pageForm) pageForm { return f[1] }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := newAccountForms(t)
			tt.prepare(p)
			signIn := func(a *testAccount) testPage {
				return p.post("/account/signin", url.Values{"username": {a.Handle}, "password": {a.Password}})
			}
			first := signIn(p.acct)
			signIn(p.other)
			before := p.state()
			page := p.submit(tt.form(formsIn(t, first)), url.Values{"token": {totp.Code(p.secret, time.Now())}})
			if after := p.state(); after != before {
				t.Errorf("it changed\n%s\nto\n%s", before, after)
			}
			if page.location != verify || !strings.Contains(page.body, outdatedPage) || !strings.Contains(page.body, "Signing in as <b>"+p.other.Handle) {
				t.Errorf("got %d %s %s, want the code page of %s", page.status, page.location, page.body, p.other.Handle)
			}

			// The page that came back still works.
			if page = p.submit(p.form(page, verify, "token"), url.Values{"token": {p.otherCode()}}); page.location != "/account" || !strings.Contains(page.body, `<span class="did">`+p.other.Did) {
				t.Errorf("the code of %s: %d %s %s", p.other.Handle, page.status, page.location, page.body)
			}
		})
	}
}

var formTag = regexp.MustCompile(`(?s)<form[^>]*action="([^"]*)".*?</form>`)

// Every form has to name the account that its page was shown for, so that its
// handler can tell.
func TestEveryFormNamesItsAccount(t *testing.T) {
	others := map[string]bool{
		"/account/signin": true, // the user types the account
		"{{ .Action }}":   true, // the app's own address
	}
	files, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	n := 0
	for _, name := range files {
		b, err := fs.ReadFile(templateFS, name)
		if err != nil {
			t.Fatal(err)
		}
		forms := formTag.FindAllStringSubmatch(string(b), -1)
		if got := strings.Count(string(b), "<form"); got != len(forms) {
			t.Errorf("%s: found %d of %d forms", name, len(forms), got)
		}
		for _, f := range forms {
			n++
			if !others[f[1]] && !strings.Contains(f[0], `name="did"`) {
				t.Errorf("%s: the form for %s doesn't name an account", name, f[1])
			}
		}
	}
	if n < 15 {
		t.Errorf("only %d forms", n)
	}
}

// Every route that a form posts to has a test here of what it does when the
// active account has changed.
func TestEveryFormRouteIsTested(t *testing.T) {
	tested := map[string]bool{
		"/account/signin":        true, // the user types the account
		"/account/switch":        true, // changes the active account
		"/account/signout":       true, // TestSignoutSignsOutTheAccountNamed
		"/account/signin/verify": true, // TestSigninCodeIsForTheAccountShown
	}
	for _, f := range activeAccountForms {
		tested[f.action] = true
	}
	s, _ := recoveryServer(t)
	for _, r := range s.echo.Routes() {
		if r.Method == "POST" && (strings.HasPrefix(r.Path, "/account") || r.Path == "/oauth/authorize") {
			if !tested[r.Path] {
				t.Errorf("no test posts to %s from an outdated page", r.Path)
			}
			delete(tested, r.Path)
		}
	}
	if len(tested) != 0 {
		t.Errorf("no such routes: %v", slices.Sorted(maps.Keys(tested)))
	}
}
