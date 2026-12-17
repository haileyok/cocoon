package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

const (
	getSessionPath = "/xrpc/com.atproto.server.getSession"
	uploadBlobPath = "/xrpc/com.atproto.repo.uploadBlob"
)

// These tests send what a check and a handler could read differently through
// whole routes: parameters and headers given twice, or written oddly.

// scopedRequests returns a function that sends requests with an OAuth token of
// scope, and its header values in order, so that one can be given twice.
func scopedRequests(t *testing.T, s *Server, did, scope string) func(method, target, body string, headers ...[2]string) *httptest.ResponseRecorder {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.FromRaw(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	jkt, access := base64.RawURLEncoding.EncodeToString(thumb), "access."+did+".token"
	if err := s.db.Create(t.Context(), &provider.OauthToken{
		Token: access, Sub: did, ClientId: "http://localhost", RefreshToken: access + "-refresh",
		ExpiresAt: time.Now().Add(time.Hour), Parameters: provider.ParRequest{Scope: scope, DpopJkt: &jkt},
	}, nil).Error; err != nil {
		t.Fatal(err)
	}
	return func(method, target, body string, headers ...[2]string) *httptest.ResponseRecorder {
		path, query, _ := strings.Cut(target, "?")
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if method == http.MethodGet {
			r = httptest.NewRequest(method, path, nil)
		}
		r.URL.RawQuery = query
		r.Header.Add("Authorization", "DPoP "+access)
		r.Header.Add("DPoP", newTestDpopProofWithKey(t, s, method, "https://"+testHostname+path, &access, priv))
		for _, h := range headers {
			r.Header.Add(h[0], h[1])
		}
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w
	}
}

// However a request names an audience and a method, a token it gets is for the
// ones its scope was checked for.
func TestServiceAuthIsForWhatWasChecked(t *testing.T) {
	s, account := endpointTestServer(t)
	const aud, lxm = "did:web:appview.test#view", "app.bsky.feed.getTimeline"
	const otherAud, otherLxm = "did:web:other.test#svc", "app.bsky.actor.getProfile"
	send := scopedRequests(t, s, account.Did, "atproto rpc:"+lxm+"?aud="+url.QueryEscape(aud))

	ways := func(name, good, bad string) []string {
		g, b := name+"="+url.QueryEscape(good), name+"="+url.QueryEscape(bad)
		escaped := fmt.Sprintf("%%%02X%s", name[0], name[1:])
		return []string{
			g, b, name + "=&" + g, name + "=&" + b, g + "&" + name + "=", b + "&" + name + "=", name + "&" + b,
			g + "&" + b, b + "&" + g, g + "&" + escaped + "=" + url.QueryEscape(bad), escaped + "=" + url.QueryEscape(bad),
			g + "&" + strings.ToUpper(name) + "=" + url.QueryEscape(bad), name + "=%zz&" + g, name + "=%zz&" + b, name + "=a;b&" + b,
			g + "&" + name + "[]=" + url.QueryEscape(bad), g + ";" + b, b + ";" + g, "",
		}
	}
	exp := time.Now().Unix() + 30
	issued := 0
	for _, a := range ways("aud", aud, otherAud) {
		for _, l := range ways("lxm", lxm, otherLxm) {
			for _, e := range []string{"", fmt.Sprintf("&exp=%d.5", exp), fmt.Sprintf("&exp=%d.5&aud=%%zz&lxm=;&exp=", exp)} {
				target := "/xrpc/com.atproto.server.getServiceAuth?" + a + "&" + l + e
				w := send(http.MethodGet, target, "")
				var res struct{ Token string }
				_ = json.Unmarshal(w.Body.Bytes(), &res)
				if w.Code != 200 {
					if w.Code >= 500 || res.Token != "" {
						t.Errorf("%s: %d %s", target, w.Code, w.Body)
					}
					continue
				}
				issued++
				claims := jwt.MapClaims{}
				if _, _, err := new(jwt.Parser).ParseUnverified(res.Token, claims); err != nil {
					t.Fatal(err)
				}
				if claims["aud"] != aud || claims["lxm"] != lxm {
					t.Errorf("%s: a token for %v at %v", target, claims["lxm"], claims["aud"])
				}
			}
		}
	}
	if issued < 20 {
		t.Fatalf("only %d requests got a token", issued)
	}
}

// Node keeps the first of two Authorization headers, and so does everything
// here: the account that is checked is the one that is served.
func TestRepeatedCredentials(t *testing.T) {
	s, alice := endpointTestServer(t)
	bob := s.createTestAccount(t, "bob.test")
	sendAlice := scopedRequests(t, s, alice.Did, "atproto")
	repo, err := s.getRepoActorByDid(t.Context(), bob.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	asBob := [2]string{"Authorization", "Bearer " + session.AccessToken}

	var who struct{ Did string }
	w := sendAlice(http.MethodGet, getSessionPath, "", asBob)
	if err := json.Unmarshal(w.Body.Bytes(), &who); err != nil || w.Code != 200 || who.Did != alice.Did {
		t.Errorf("alice's token and then bob's: %d %s", w.Code, w.Body)
	}
	// Bob's password session may do what alice's grant may not.
	w = sendAlice(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"new.pds.test"}`, asBob, [2]string{"Content-Type", "application/json"})
	if w.Code != 403 {
		t.Errorf("a grant without the scope, followed by a session that needs none: %d %s", w.Code, w.Body)
	}
	// Two proofs are one header that is no JWT.
	if w = sendAlice(http.MethodGet, getSessionPath, "", [2]string{"DPoP", "x"}); w.Code/100 != 4 {
		t.Errorf("two proofs: %d %s", w.Code, w.Body)
	}
}

// The type that uploadBlob stores is one the grant covers.
func TestUploadBlobStoresTheTypeThatWasChecked(t *testing.T) {
	s, account := endpointTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	send := scopedRequests(t, s, account.Did, "atproto blob:image/*")
	stored := 0
	for i, types := range [][]string{
		{"image/png"}, {"IMAGE/PNG"}, {"image/png; charset=utf-8"}, {"image/png", "video/mp4"}, {"video/mp4", "image/png"},
		{"image/png, video/mp4"}, {"video/mp4;image/png"}, {"image/png;video/mp4"}, {" image/png "}, {"", "video/mp4"},
		{"image/*"}, {"image/png/video"}, {"image/"}, {"/png"}, {";image/png"}, {"video/mp4; x=\"image/png\""}, {"image/png\tvideo/mp4"}, {},
	} {
		var headers [][2]string
		for _, v := range types {
			headers = append(headers, [2]string{"Content-Type", v})
		}
		w := send(http.MethodPost, uploadBlobPath, fmt.Sprintf("plain content %d", i), headers...)
		if w.Code != 200 {
			if w.Code >= 500 {
				t.Errorf("%q: %d %s", types, w.Code, w.Body)
			}
			continue
		}
		stored++
		var res struct{ Blob struct{ MimeType string } }
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || !strings.HasPrefix(strings.ToLower(res.Blob.MimeType), "image/") {
			t.Errorf("%q stored a blob as %q", types, res.Blob.MimeType)
		}
	}
	if stored < 5 {
		t.Fatalf("only %d uploads were stored", stored)
	}
}

// Echo parses a query once, when it is first asked for a parameter. Whatever New
// puts in front of a method may do that, before the query is rewritten.
func TestQueryReadBeforeTheCheck(t *testing.T) {
	for _, readFirst := range []bool{false, true} {
		s := newServerFromArgs(t, "test")
		if readFirst {
			s.echo.Pre(func(next echo.HandlerFunc) echo.HandlerFunc {
				return func(e echo.Context) error {
					e.QueryParam("actor")
					return next(e)
				}
			})
		}
		const nsid = "app.bsky.actor.getProfile"
		s.handleMethod(nsid, func(e echo.Context) error {
			p, err := xrpc.GetParams(e, nsid)
			if err != nil {
				return err
			}
			var bound struct {
				Actor string `query:"actor"`
			}
			if err := bindQuery(e, &bound); err != nil {
				return err
			}
			return e.JSON(200, []string{p.String("actor"), e.QueryParam("actor"), bound.Actor, e.Request().URL.Query().Get("actor")})
		})
		for _, q := range []string{"actor=alice.test", "actor=&actor=alice.test", "actor&%61ctor=alice.test", "actor=alice.test&actor=&x=%zz"} {
			w := serve(s, http.MethodGet, "/xrpc/"+nsid+"?"+q, "", nil)
			if want := `["alice.test","alice.test","alice.test","alice.test"]`; w.Body.String() != want {
				t.Errorf("read first: %v, %s: %d %s", readFirst, q, w.Code, w.Body)
			}
		}
	}
}
