package main

import (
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
}

var as oauthServer

const (
	oauthRedirect = "http://127.0.0.1/"
	oauthScope    = "atproto transition:generic transition:chat.bsky"
)

// A client on the user's own machine needs no document that the server would
// have to fetch.
var oauthClientID = "http://localhost?" + url.Values{"redirect_uri": {oauthRedirect}, "scope": {oauthScope}}.Encode()

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// proof is a DPoP proof for one request, with the access token it is for, if
// any.
func (s *oauthSession) proof(method, uri, token string) string {
	header, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": s.jwk})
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
	payload, _ := json.Marshal(claims)
	input := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(input))
	r, ss, err := ecdsa.Sign(crand.Reader, s.key, sum[:])
	if err != nil {
		log.Fatal(err)
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	return input + "." + b64(sig[:])
}

// do sends a request with a proof, and once more if the server wants a newer
// nonce in it.
func (s *oauthSession) do(ctx context.Context, lg *loadgen, method, uri, token string, form url.Values, out any) error {
	for try := 0; ; try++ {
		var body io.Reader
		if form != nil {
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
		req.Header.Set("X-Forwarded-For", pclient.AnyIP())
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
	return url.Values{"client_id": {oauthClientID}, "redirect_uri": {oauthRedirect}, "response_type": {"code"}, "scope": {oauthScope},
		"state": {"st"}, "code_challenge": {b64(sum[:])}, "code_challenge_method": {"S256"}}, verifier
}

// openOauth signs accounts in to an app.
func (lg *loadgen) openOauth(ctx context.Context) error {
	var meta struct {
		Issuer string `json:"issuer"`
	}
	if err := lg.c.GetJSON(ctx, "/.well-known/oauth-authorization-server", &meta); err != nil {
		return err
	}
	as.issuer = strings.TrimRight(meta.Issuer, "/")
	start := time.Now()
	as.sessions = make([]*oauthSession, pt.sessions)
	next := make([]int, pt.sessions)
	for i := range next {
		next[i] = i
	}
	err := forEach(ctx, next, 8, func(i int) (err error) {
		as.sessions[i], err = lg.signIn(ctx, lg.normal[i%len(lg.normal)])
		return err
	})
	if err != nil {
		return err
	}
	as.free = make(chan *oauthSession, len(as.sessions))
	for _, s := range as.sessions {
		as.free <- s
	}
	log.Printf("opened %d OAuth sessions in %s", len(as.sessions), time.Since(start).Round(time.Millisecond))
	return nil
}

func (lg *loadgen) signIn(ctx context.Context, a *pclient.Account) (*oauthSession, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		return nil, err
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	s := &oauthSession{account: a, key: key, jwk: map[string]string{"kty": "EC", "crv": "P-256", "x": b64(point[1:33]), "y": b64(point[33:])}}
	var par struct {
		RequestURI string `json:"request_uri"`
	}
	form, verifier := parForm()
	if err := s.do(ctx, lg, http.MethodPost, "/oauth/par", "", form, &par); err != nil {
		return nil, fmt.Errorf("PAR: %w", err)
	}
	b := browser{base: lg.c.Base, origin: as.issuer, jar: map[string]string{}}
	code, err := b.approve(ctx, a, par.RequestURI)
	if err != nil {
		return nil, fmt.Errorf("signing in: %w", err)
	}
	if err := s.token(ctx, lg, url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {oauthRedirect}, "code": {code}, "code_verifier": {verifier}}); err != nil {
		return nil, fmt.Errorf("exchanging the code: %w", err)
	}
	return s, nil
}

func (s *oauthSession) token(ctx context.Context, lg *loadgen, form url.Values) error {
	form.Set("client_id", oauthClientID)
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
	page, text, err := b.do(ctx, http.MethodGet, "/oauth/authorize?"+query, "", "", nav)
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
		resp, text, err := b.do(ctx, http.MethodPost, "/@atproto/oauth-provider/~api"+endpoint, "application/json", string(body), h)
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
	if err := api("/sign-in", "", map[string]any{"locale": "en", "identifier": a.Handle, "password": a.Password, "remember": true}, &in); err != nil {
		return nil, err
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
	resp, _, err := b.do(ctx, http.MethodGet, u.RequestURI(), "", "", nav)
	return resp, err
}

func (b *browser) approveOnCocoon(ctx context.Context, a *pclient.Account, query, requestURI string, page *http.Response, nav map[string]string) (*http.Response, error) {
	const form = "application/x-www-form-urlencoded"
	if loc := page.Header.Get("Location"); page.StatusCode == http.StatusSeeOther && strings.HasPrefix(loc, "/account/signin") {
		in, text, err := b.do(ctx, http.MethodPost, "/account/signin", form,
			url.Values{"username": {a.Handle}, "password": {a.Password}, "query_params": {query}}.Encode(), map[string]string{"Origin": b.origin})
		if err != nil {
			return nil, err
		}
		if in.StatusCode != http.StatusSeeOther {
			return nil, fmt.Errorf("sign-in: %d %.300s", in.StatusCode, text)
		}
		if page, text, err = b.do(ctx, http.MethodGet, in.Header.Get("Location"), "", "", nav); err != nil {
			return nil, err
		} else if page.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("consent page: %d %.300s", page.StatusCode, text)
		}
	}
	resp, _, err := b.do(ctx, http.MethodPost, "/oauth/authorize", form,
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
		lg.timed(ctx, "oauth.token(refresh)", func() (int64, error) {
			return 0, s.token(ctx, lg, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.refresh}})
		})
		as.free <- s
	case <-ctx.Done():
	}
}
