package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
)

// oauthSession is an app's OAuth session with one account.
type oauthSession struct {
	account         *pclient.Account
	key             *ecdsa.PrivateKey
	jwk             map[string]string
	access, refresh string
}

type oauthServer struct {
	issuer   string
	nonce    atomic.Pointer[string]
	sessions []*oauthSession
	free     chan *oauthSession
	codes    chan *oauthCode
	app      *ecdsa.PrivateKey // the key of -one-app's app
}

// oauthCode is what an app has once its user has consented: a code to
// exchange for tokens.
type oauthCode struct {
	session        *oauthSession
	code, verifier string
}

var as oauthServer

const oauthScope = "atproto transition:generic transition:chat.bsky"

// A client on the user's own machine needs no document that the server would
// have to fetch. For -one-app see makeApp.
var (
	oauthRedirect = "http://127.0.0.1/"
	oauthClientID = "http://localhost?" + url.Values{"redirect_uri": {oauthRedirect}, "scope": {oauthScope}}.Encode()
)

// oneAppAddress is where all requests of -one-app's server come from.
const oneAppAddress = "203.0.113.7"

const oneAppKeyID = "app-key"

// makeApp becomes an app with a server and a key of its own. The AppView stub
// serves its document.
func makeApp(ctx context.Context) error {
	var err error
	if as.app, err = ecdsa.GenerateKey(elliptic.P256(), crand.Reader); err != nil {
		return err
	}
	const origin, path = "https://appview.zz", "/app/client-metadata.json"
	oauthClientID, oauthRedirect = origin+path, origin+"/callback"
	jwk, err := publicJWK(as.app)
	if err != nil {
		return err
	}
	jwk["kid"], jwk["alg"], jwk["use"] = oneAppKeyID, "ES256", "sig"
	doc, err := json.Marshal(map[string]any{
		"client_id": oauthClientID, "client_name": "One app", "client_uri": origin, "application_type": "web",
		"redirect_uris": []string{oauthRedirect}, "scope": oauthScope,
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
		"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_signing_alg": "ES256",
		"dpop_bound_access_tokens": true, "jwks": map[string]any{"keys": []any{jwk}},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pt.stub+"/document?path="+url.QueryEscape(path), bytes.NewReader(doc))
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("the AppView stub: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the AppView stub took no document: %s", resp.Status)
	}
	return nil
}

func publicJWK(key *ecdsa.PrivateKey) (map[string]string, error) {
	point, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	return map[string]string{"kty": "EC", "crv": "P-256", "x": b64(point[1:33]), "y": b64(point[33:])}, nil
}

// signJWT returns header.claims.signature, with ES256.
func signJWT(key *ecdsa.PrivateKey, header, claims map[string]any) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(input))
	r, ss, err := ecdsa.Sign(crand.Reader, key, sum[:])
	if err != nil {
		log.Fatal(err)
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	return input + "." + b64(sig[:])
}

// identify says in form which app asks, and proves it if the app has a key.
func identify(form url.Values) {
	form.Set("client_id", oauthClientID)
	if as.app == nil {
		return
	}
	var jti [12]byte
	_, _ = crand.Read(jti[:])
	now := time.Now().Unix()
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", signJWT(as.app, map[string]any{"alg": "ES256", "kid": oneAppKeyID},
		map[string]any{"iss": oauthClientID, "sub": oauthClientID, "aud": as.issuer, "jti": b64(jti[:]), "iat": now, "exp": now + 60}))
}

// appAddress is where a request of an app comes from: with -one-app always the
// same, otherwise somewhere else each time.
func appAddress() string {
	if as.app != nil {
		return oneAppAddress
	}
	return pclient.AnyIP()
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// proof is a DPoP proof for one request, with the access token it is for, if
// any.
func (s *oauthSession) proof(method, uri, token string) string {
	var jti [12]byte
	_, _ = crand.Read(jti[:])
	uri, _, _ = strings.Cut(uri, "?")
	claims := map[string]any{"jti": b64(jti[:]), "htm": method, "htu": as.issuer + uri, "iat": time.Now().Unix()}
	if n := as.nonce.Load(); n != nil {
		claims["nonce"] = *n
	}
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		claims["ath"] = b64(sum[:])
	}
	return signJWT(s.key, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": s.jwk}, claims)
}

// do sends a request with a proof, and once more if the server wants a newer
// nonce in it.
func (s *oauthSession) do(ctx context.Context, lg *loadgen, method, uri, token string, form url.Values, out any) error {
	for try := 0; ; try++ {
		var body io.Reader
		if form != nil {
			identify(form) // anew for each try: a server takes an assertion once
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequestWithContext(ctx, method, lg.c.Base+uri, body)
		if err != nil {
			return err
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if token != "" {
			req.Header.Set("Authorization", "DPoP "+token)
		}
		req.Header.Set("DPoP", s.proof(method, uri, token))
		req.Header.Set("X-Forwarded-For", appAddress())
		if lg.cfg.gzip {
			req.Header.Set("Accept-Encoding", "gzip")
		}
		resp, err := lg.c.HTTP.Do(req)
		if err != nil {
			return err
		}
		if n := resp.Header.Get("DPoP-Nonce"); n != "" {
			if old := as.nonce.Load(); old == nil || *old != n {
				as.nonce.Store(&n)
			}
		}
		err = decodeBody(resp, out)
		if err != nil && try == 0 && strings.Contains(err.Error(), "use_dpop_nonce") {
			continue
		}
		return err
	}
}

// parForm begins an authorization. Servers accept a code challenge only once.
func parForm() (form url.Values, verifier string) {
	var secret [32]byte
	_, _ = crand.Read(secret[:])
	verifier = b64(secret[:])
	sum := sha256.Sum256([]byte(verifier))
	return url.Values{"redirect_uri": {oauthRedirect}, "response_type": {"code"}, "scope": {oauthScope},
		"state": {"st"}, "code_challenge": {b64(sum[:])}, "code_challenge_method": {"S256"}}, verifier
}

func (lg *loadgen) findIssuer(ctx context.Context) error {
	var meta struct {
		Issuer string `json:"issuer"`
	}
	if err := lg.c.GetJSON(ctx, "/.well-known/oauth-authorization-server", &meta); err != nil {
		return err
	}
	as.issuer = strings.TrimRight(meta.Issuer, "/")
	if pt.oneApp {
		return makeApp(ctx)
	}
	return nil
}

// openOauth signs accounts in to an app.
func (lg *loadgen) openOauth(ctx context.Context) error {
	if err := lg.findIssuer(ctx); err != nil {
		return err
	}
	start := time.Now()
	if ok, err := lg.keptOauth(); err != nil {
		return err
	} else if !ok {
		as.sessions = make([]*oauthSession, pt.sessions)
		next := make([]int, pt.sessions)
		for i := range next {
			next[i] = i
		}
		if err := forEach(ctx, next, 8, func(i int) (err error) {
			as.sessions[i], err = lg.signIn(ctx, lg.normal[i%len(lg.normal)])
			return err
		}); err != nil {
			return err
		}
	}
	as.free = make(chan *oauthSession, len(as.sessions))
	for _, s := range as.sessions {
		as.free <- s
	}
	log.Printf("opened %d OAuth sessions in %s", len(as.sessions), time.Since(start).Round(time.Millisecond))
	return nil
}

func (lg *loadgen) signIn(ctx context.Context, a *pclient.Account) (*oauthSession, error) {
	c, err := lg.askConsent(ctx, a, lg.newBrowser(), nil)
	if err != nil {
		return nil, err
	}
	return c.session, c.exchange(ctx, lg)
}

func (lg *loadgen) newBrowser() *browser {
	return &browser{base: lg.c.Base, origin: as.issuer, jar: map[string]string{}}
}

// askConsent goes through a sign-in up to the code. timed, if not nil, is told
// how long each step took.
func (lg *loadgen) askConsent(ctx context.Context, a *pclient.Account, b *browser, timed func(string, time.Duration)) (*oauthCode, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		return nil, err
	}
	jwk, err := publicJWK(key)
	if err != nil {
		return nil, err
	}
	s := &oauthSession{account: a, key: key, jwk: jwk}
	var par struct {
		RequestURI string `json:"request_uri"`
	}
	form, verifier := parForm()
	start := time.Now()
	if err := s.do(ctx, lg, http.MethodPost, "/oauth/par", "", form, &par); err != nil {
		return nil, fmt.Errorf("PAR: %w", err)
	}
	if timed != nil {
		timed("par", time.Since(start))
	}
	b.timed = timed
	code, err := b.approve(ctx, a, par.RequestURI)
	if err != nil {
		return nil, fmt.Errorf("signing in: %w", err)
	}
	return &oauthCode{session: s, code: code, verifier: verifier}, nil
}

func (c *oauthCode) exchange(ctx context.Context, lg *loadgen) error {
	err := c.session.token(ctx, lg, url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {oauthRedirect}, "code": {c.code}, "code_verifier": {c.verifier}})
	if err != nil {
		return fmt.Errorf("exchanging the code: %w", err)
	}
	return nil
}

// prepareCodes has users consent, each -codes / -sessions times, so that
// pt:oauth.code can exchange codes and do nothing else. A code is good for
// five minutes.
func (lg *loadgen) prepareCodes(ctx context.Context) error {
	if err := lg.findIssuer(ctx); err != nil {
		return err
	}
	start := time.Now()
	as.codes = make(chan *oauthCode, pt.codes)
	users := make([]int, pt.sessions)
	for i := range users {
		users[i] = i
	}
	err := forEach(ctx, users, 16, func(i int) error {
		b := lg.newBrowser() // stays signed in
		for n := i; n < pt.codes; n += len(users) {
			c, err := lg.askConsent(ctx, lg.normal[i%len(lg.normal)], b, nil)
			if err != nil {
				return err
			}
			as.codes <- c
		}
		return nil
	})
	log.Printf("prepared %d codes in %s", len(as.codes), time.Since(start).Round(time.Millisecond))
	return err
}

func (s *oauthSession) token(ctx context.Context, lg *loadgen, form url.Values) error {
	var out struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	if err := s.do(ctx, lg, http.MethodPost, "/oauth/token", "", form, &out); err != nil {
		return err
	}
	s.access, s.refresh = out.Access, out.Refresh
	return nil
}

// browser goes through the pages on which a user signs in and consents.
type browser struct {
	base, origin string
	jar          map[string]string
	signedIn     bool // the server knows the user by a cookie, and asks only for consent
	timed        func(step string, took time.Duration)
}

// step is do, timed.
func (b *browser) step(ctx context.Context, name, method, uri, contentType, body string, h map[string]string) (*http.Response, string, error) {
	start := time.Now()
	resp, text, err := b.do(ctx, method, uri, contentType, body, h)
	if b.timed != nil && err == nil {
		b.timed(name, time.Since(start))
	}
	return resp, text, err
}

var noRedirect = &http.Client{
	Timeout:       time.Minute,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (b *browser) do(ctx context.Context, method, uri, contentType, body string, h map[string]string) (*http.Response, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, b.base+uri, strings.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-For", pclient.AnyIP())
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	var cookies []string
	for k, v := range b.jar {
		cookies = append(cookies, k+"="+v)
	}
	slices.Sort(cookies)
	req.Header.Set("Cookie", strings.Join(cookies, "; "))
	resp, err := noRedirect.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	for _, sc := range resp.Header.Values("Set-Cookie") {
		k, v, _ := strings.Cut(strings.SplitN(sc, ";", 2)[0], "=")
		b.jar[k] = v
	}
	return resp, string(raw), err
}

// approve returns the code that the client is redirected with.
func (b *browser) approve(ctx context.Context, a *pclient.Account, requestURI string) (string, error) {
	nav := map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "cross-site", "Accept": "text/html"}
	query := url.Values{"client_id": {oauthClientID}, "request_uri": {requestURI}}.Encode()
	page, text, err := b.step(ctx, "page", http.MethodGet, "/oauth/authorize?"+query, "", "", nav)
	if err != nil {
		return "", err
	}
	var last *http.Response
	if strings.Contains(text, "oauth-provider") {
		last, err = b.approveOnReference(ctx, a, query, nav)
	} else {
		last, err = b.approveOnCocoon(ctx, a, query, requestURI, page, nav)
	}
	if err != nil {
		return "", err
	}
	to, err := url.Parse(last.Header.Get("Location"))
	if err != nil {
		return "", err
	}
	if code := to.Query().Get("code"); code != "" {
		b.signedIn = true
		return code, nil
	}
	return "", fmt.Errorf("%d to %q has no code", last.StatusCode, to)
}

func (b *browser) approveOnReference(ctx context.Context, a *pclient.Account, query string, nav map[string]string) (*http.Response, error) {
	referer := b.origin + "/oauth/authorize?" + query
	api := func(endpoint, bearer string, in, out any) error {
		h := map[string]string{"Referer": referer, "Origin": b.origin, "Sec-Fetch-Mode": "same-origin", "Sec-Fetch-Site": "same-origin",
			"Sec-Fetch-Dest": "empty", "X-Csrf-Token": b.jar["csrf-token"]}
		if bearer != "" {
			h["Authorization"] = "Bearer " + bearer
		}
		body, _ := json.Marshal(in)
		resp, text, err := b.step(ctx, endpoint[1:], http.MethodPost, "/@atproto/oauth-provider/~api"+endpoint, "application/json", string(body), h)
		if err == nil && resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("%s: %d %.300s", endpoint, resp.StatusCode, text)
		}
		if err != nil {
			return err
		}
		return json.Unmarshal([]byte(text), out)
	}
	var in struct {
		EphemeralToken string `json:"ephemeralToken"`
	}
	if !b.signedIn {
		if err := api("/sign-in", "", map[string]any{"locale": "en", "identifier": a.Handle, "password": a.Password, "remember": true}, &in); err != nil {
			return nil, err
		}
	}
	var out struct {
		URL string `json:"url"`
	}
	if err := api("/consent", in.EphemeralToken, map[string]any{"did": a.DID}, &out); err != nil {
		return nil, err
	}
	u, err := url.Parse(out.URL)
	if err != nil {
		return nil, err
	}
	nav["Sec-Fetch-Site"], nav["Referer"] = "same-origin", referer
	resp, _, err := b.step(ctx, "redirect", http.MethodGet, u.RequestURI(), "", "", nav)
	return resp, err
}

func (b *browser) approveOnCocoon(ctx context.Context, a *pclient.Account, query, requestURI string, page *http.Response, nav map[string]string) (*http.Response, error) {
	const form = "application/x-www-form-urlencoded"
	if loc := page.Header.Get("Location"); page.StatusCode == http.StatusSeeOther && strings.HasPrefix(loc, "/account/signin") {
		in, text, err := b.step(ctx, "sign-in", http.MethodPost, "/account/signin", form,
			url.Values{"username": {a.Handle}, "password": {a.Password}, "query_params": {query}}.Encode(), map[string]string{"Origin": b.origin})
		if err != nil {
			return nil, err
		}
		if in.StatusCode != http.StatusSeeOther {
			return nil, fmt.Errorf("sign-in: %d %.300s", in.StatusCode, text)
		}
		if page, text, err = b.step(ctx, "page after sign-in", http.MethodGet, in.Header.Get("Location"), "", "", nav); err != nil {
			return nil, err
		} else if page.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("consent page: %d %.300s", page.StatusCode, text)
		}
	}
	resp, _, err := b.step(ctx, "consent", http.MethodPost, "/oauth/authorize", form,
		url.Values{"request_uri": {requestURI}, "did": {a.DID}, "accept_or_reject": {"accept"}}.Encode(), map[string]string{"Origin": b.origin})
	return resp, err
}

// --- the workloads ---

func (lg *loadgen) parOp(ctx context.Context, r *rand.Rand) {
	s := as.sessions[r.IntN(len(as.sessions))]
	lg.timed(ctx, "oauth.par", func() (int64, error) {
		form, _ := parForm()
		return 0, s.do(ctx, lg, http.MethodPost, "/oauth/par", "", form, nil)
	})
}

// oauthSignInOp is a whole sign-in to an app, in a browser that doesn't know
// the user yet.
func (lg *loadgen) oauthSignInOp(ctx context.Context, r *rand.Rand) {
	a := lg.normal[r.IntN(len(lg.normal))]
	lg.timed(ctx, "oauth sign-in", func() (int64, error) {
		part := func(step string, d time.Duration) {
			if ctx.Err() == nil {
				lg.stats.recordPart("sign-in: "+step, d)
			}
		}
		c, err := lg.askConsent(ctx, a, lg.newBrowser(), part)
		if err != nil {
			return 0, err
		}
		start := time.Now()
		if err = c.exchange(ctx, lg); err == nil {
			part("token", time.Since(start))
		}
		return 0, err
	})
}

// oauthCodeOp exchanges a code that prepareCodes left.
func (lg *loadgen) oauthCodeOp(ctx context.Context, _ *rand.Rand) {
	select {
	case c := <-as.codes:
		lg.timed(ctx, "oauth.token(code)", func() (int64, error) { return 0, c.exchange(ctx, lg) })
	default:
		log.Fatal("no codes left: the run needs a larger -codes")
	}
}

func (lg *loadgen) oauthGet(method, query string) opFunc {
	uri := "/xrpc/" + method
	if query != "" {
		uri += "?" + query
	}
	return func(ctx context.Context, r *rand.Rand) {
		s := as.sessions[r.IntN(len(as.sessions))]
		lg.timed(ctx, "dpop."+method, func() (int64, error) {
			return 0, s.do(ctx, lg, http.MethodGet, uri, s.access, nil, nil)
		})
	}
}

// oauthRefreshOp exchanges a refresh token, which no other worker uses
// meanwhile.
func (lg *loadgen) oauthRefreshOp(ctx context.Context, _ *rand.Rand) {
	select {
	case s := <-as.free:
		lg.whole(ctx, "oauth.token(refresh)", func(ctx context.Context) error {
			return s.token(ctx, lg, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.refresh}})
		})
		as.free <- s
	case <-ctx.Done():
	}
}
