package server

import (
	"context"
	"crypto"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// passedOnTest is a server with an AppView, which notes the token of the last
// request it got, and an account as the handlers of the last request saw it.
type passedOnTest struct {
	*Server
	acct    *testAccount
	auth    string // the AppView's, "" if it got no request
	account any
}

func newPassedOnTest(t *testing.T) *passedOnTest {
	p := &passedOnTest{Server: newTestServer(t)}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(upstream.Close)
	p.proxyHTTPClient = proxyTestHTTPClient(t, upstream)
	attachOauthProvider(t, p.Server)
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc("did:web:appview.test", &identity.DidDoc{Id: "did:web:appview.test", Service: []identity.DidDocService{{Id: "#view", ServiceEndpoint: "https://203.0.113.10"}}}); err != nil {
		t.Fatal(err)
	}
	p.passport = identity.NewPassport(upstream.Client(), cache)
	p.config.FallbackProxy = "did:web:appview.test#view"
	p.echo = echo.New()
	p.echo.Validator = newTestValidator()
	p.echo.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(e echo.Context) error {
			err := next(e)
			p.account = e.Get("repo")
			return err
		}
	})
	p.addRoutes()
	p.acct = p.createTestAccount(t, "passed.pds.test")
	return p
}

// signIns are the ways a request can say whose it is.
var signIns = map[string]func(t *testing.T, p *passedOnTest) func(*http.Request){
	"password": func(t *testing.T, p *passedOnTest) func(*http.Request) {
		token := mustCreateSession(t, p.Server, p.acct.Did).AccessToken
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
	},
	"OAuth": func(t *testing.T, p *passedOnTest) func(*http.Request) {
		key, access := newTestDpopKey(t), "passed-on-access"
		pub, err := jwk.FromRaw(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		thumb, err := pub.Thumbprint(crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		jkt := base64.RawURLEncoding.EncodeToString(thumb)
		insertOauthToken(t, p.Server, provider.OauthToken{Token: access, Sub: p.acct.Did, ClientId: "http://localhost", ExpiresAt: time.Now().Add(time.Hour), Parameters: provider.ParRequest{Scope: "transition:generic identity:* rpc:*?aud=" + url.QueryEscape(p.config.FallbackProxy), DpopJkt: &jkt}})
		return func(r *http.Request) {
			r.Header.Set("Authorization", "DPoP "+access)
			r.Header.Set("DPoP", newTestDpopProofWithKey(t, p.Server, r.Method, "https://"+testHostname+r.URL.String(), &access, key))
		}
	},
}

func (p *passedOnTest) call(verb, method string, sign func(*http.Request)) *httptest.ResponseRecorder {
	p.auth, p.account = "", nil
	r := httptest.NewRequest(verb, "/xrpc/"+method, nil)
	sign(r)
	w := httptest.NewRecorder()
	p.echo.ServeHTTP(w, r)
	return w
}

func TestPassedOnRequestSaysWhoItIsFrom(t *testing.T) {
	for name, signIn := range signIns {
		t.Run(name, func(t *testing.T) {
			p := newPassedOnTest(t)
			sign := signIn(t, p)
			key, err := atcrypto.ParsePrivateK256(p.acct.SigningKey)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range [][2]string{{"GET", "app.bsky.notification.getUnreadCount"}, {"POST", "app.bsky.notification.updateSeen"}} {
				if w := p.call(m[0], m[1], sign); w.Code != 200 {
					t.Fatal(m[1], w.Code, w.Body)
				}
				token := strings.TrimPrefix(p.auth, "Bearer ")
				checkServiceToken(t, token, key.PublicKey())
				claims := jwt.MapClaims{}
				if _, _, err := new(jwt.Parser).ParseUnverified(token, claims); err != nil {
					t.Fatal(err)
				}
				if claims["iss"] != p.acct.Did || claims["lxm"] != m[1] {
					t.Errorf("%s: the AppView was told %v", m[1], claims)
				}
				if _, ok := p.account.(*passedOnAccount); !ok {
					t.Errorf("%s: read a %T for a request that is only passed on", m[1], p.account)
				}
			}
			// A method with a handler here gets all of the account.
			p.call("GET", "app.bsky.feed.getTimeline", sign)
			if acct, ok := p.account.(*models.RepoActor); !ok || acct.Handle != p.acct.Handle || acct.Email != p.acct.Email {
				t.Errorf("getTimeline's account is %T", p.account)
			}
		})
	}
}

// What an agent may not do goes by the account as well, also for methods that
// aren't known here.
func TestPassedOnRequestOfAgent(t *testing.T) {
	for name, signIn := range signIns {
		t.Run(name, func(t *testing.T) {
			p := newPassedOnTest(t)
			sign := signIn(t, p)
			const method = "com.atproto.identity.somethingNew"
			if w := p.call("POST", method, sign); w.Code != 200 || p.auth == "" {
				t.Fatalf("not an agent: %d %s", w.Code, w.Body)
			}
			if err := p.db.Exec(context.Background(), "UPDATE repos SET agent = ? WHERE did = ?", nil, true, p.acct.Did).Error; err != nil {
				t.Fatal(err)
			}
			if w := p.call("POST", method, sign); w.Code != 403 || p.auth != "" || !strings.Contains(w.Body.String(), "agent accounts") {
				t.Errorf("an agent: %d %s, passed on: %v", w.Code, w.Body, p.auth != "")
			}
			if w := p.call("GET", "app.bsky.notification.getUnreadCount", sign); w.Code != 200 {
				t.Errorf("an agent's unread count: %d %s", w.Code, w.Body)
			}
		})
	}
}

// A session that is over is refused in the same way as by a method with a handler
// here, and at once.
func TestPassedOnRequestAfterItsSession(t *testing.T) {
	ref := "test"
	for state, end := range map[string]func(p *passedOnTest) error{
		"new password": func(p *passedOnTest) error {
			return p.db.Exec(context.Background(), "UPDATE repos SET session_version = session_version + 1 WHERE did = ?", nil, p.acct.Did).Error
		},
		"takedown": func(p *passedOnTest) error { return p.setRepoTakedown(context.Background(), p.acct.Did, true, &ref) },
		"account gone": func(p *passedOnTest) error {
			return p.db.Exec(context.Background(), "DELETE FROM repos WHERE did = ?", nil, p.acct.Did).Error
		},
	} {
		for name, signIn := range signIns {
			t.Run(state+"/"+name, func(t *testing.T) {
				p := newPassedOnTest(t)
				p.evtman = p.newTestEvtman(t)
				sign := signIn(t, p)
				if w := p.call("GET", "app.bsky.notification.getUnreadCount", sign); w.Code != 200 {
					t.Fatal(w.Code, w.Body)
				}
				if err := end(p); err != nil {
					t.Fatal(err)
				}
				got := p.call("GET", "app.bsky.notification.getUnreadCount", sign)
				passed := p.auth != ""
				want := p.call("GET", "app.bsky.feed.getTimeline", sign)
				if passed || got.Code < 400 || got.Code != want.Code || got.Body.String() != want.Body.String() {
					t.Errorf("%d %s, passed on: %v; getTimeline: %d %s", got.Code, got.Body, passed, want.Code, want.Body)
				}
			})
		}
	}
}
