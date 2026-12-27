package server

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
)

// proxyTarget is a service that requests can be proxied to.
type proxyTarget struct {
	did, serviceID string // serviceID has no '#'
	endpoint       string
}

// audience is the did#serviceId form that scopes name. Service tokens keep the
// bare DID, for compatibility with upstream services.
func (t proxyTarget) audience() string { return t.did + "#" + t.serviceID }

// origin is where the service's methods are. Requests carry a token that acts
// as the user, so the endpoint has to be https.
func (t proxyTarget) origin() (*url.URL, error) {
	u, err := url.Parse(t.endpoint)
	if err != nil || u.Scheme != "https" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("unusable service endpoint %q", t.endpoint)
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// methodURL is the address of one of the service's methods.
func (t proxyTarget) methodURL(method string, params url.Values) (string, error) {
	u, err := t.origin()
	if err != nil {
		return "", err
	}
	u.Path, u.RawQuery = "/xrpc/"+method, params.Encode()
	return u.String(), nil
}

// parseProxyHeader splits a did#serviceId proxy target, as the reference's
// parseProxyHeader does.
func parseProxyHeader(header string) (did, serviceID string, err error) {
	did, serviceID, ok := strings.Cut(header, "#")
	switch {
	case ok && did == "":
		return "", "", badProxyTarget("no did specified in proxy header")
	case serviceID == "":
		return "", "", badProxyTarget("no service id specified in proxy header")
	case strings.Contains(serviceID, "#"):
		return "", "", badProxyTarget("invalid proxy header format")
	case strings.Contains(header, " "):
		return "", "", badProxyTarget("proxy header cannot contain spaces")
	}
	// The DID goes into a URL to look it up. One that is malformed can't be
	// resolved, which is what the client is told. (The reference fails with
	// a 500 here.)
	if _, err := atmos.ParseDID(did); err != nil {
		return "", "", badProxyTarget("could not resolve proxy did").because(err)
	}
	return did, serviceID, nil
}

func badProxyTarget(message string) *proxyError {
	return &proxyError{status: http.StatusBadRequest, name: "InvalidRequest", message: message}
}

// proxyTargetFor returns the service a request for method goes to: the one its
// atproto-proxy header names, or else the default. See checkSigner for whose
// requests go to none.
func (s *Server) proxyTargetFor(e echo.Context, method string) (proxyTarget, error) {
	if err := s.checkSigner(e); err != nil {
		return proxyTarget{}, err
	}
	ctx, header := e.Request().Context(), e.Request().Header.Get("atproto-proxy")
	if header != "" && header != s.config.FallbackProxy {
		return s.resolveProxyTarget(ctx, header)
	}
	service := cmp.Or(header, s.defaultService(method))
	if service == "" {
		return proxyTarget{}, badProxyTarget("No service configured for " + method)
	}
	return s.resolveConfigured(ctx, service)
}

// resolveConfigured is resolveProxyTarget for a service from the settings. The
// client didn't choose it, so if it can't be resolved, that is not a mistake
// in the request.
func (s *Server) resolveConfigured(ctx context.Context, service string) (proxyTarget, error) {
	target, err := s.resolveProxyTarget(ctx, service)
	if err != nil {
		return proxyTarget{}, unreachable(err)
	}
	return target, nil
}

// ozoneMethods are the methods that belong to a moderation service, as in the
// reference's defaultService. Others of tools.ozone.* go to the AppView.
var ozoneMethods = func() map[string]bool {
	m := map[string]bool{}
	for group, names := range map[string]string{
		"inbox":         "appealActionedSubject",
		"communication": "createTemplate deleteTemplate listTemplates updateTemplate",
		"moderation": "cancelScheduledActions emitEvent emitEvents getAccountTimeline getEvent getRecord getRepo " +
			"listScheduledActions queryEvents queryStatuses scheduleAction searchRepos",
		"safelink":     "addRule queryEvents queryRules removeRule syncSource updateRule",
		"team":         "addMember deleteMember listMembers updateMember",
		"verification": "grantVerifications listVerifications revokeVerifications",
	} {
		for _, name := range strings.Fields(names) {
			m["tools.ozone."+group+"."+name] = true
		}
	}
	return m
}()

// defaultService is the did#serviceId that requests for method go to when they
// name no service, or "" if none is configured.
func (s *Server) defaultService(method string) string {
	switch {
	case ozoneMethods[method]:
		return s.config.ModProxy
	case method == "com.atproto.moderation.createReport":
		return s.config.ReportProxy
	}
	return s.config.FallbackProxy
}

// resolveProxyTarget finds the endpoint of a did#serviceId in its DID document.
func (s *Server) resolveProxyTarget(ctx context.Context, header string) (proxyTarget, error) {
	did, serviceID, err := parseProxyHeader(header)
	if err != nil {
		return proxyTarget{}, err
	}
	doc, err := s.passport.FetchDoc(ctx, did)
	if hasNoDIDDoc(did, err) {
		return proxyTarget{}, badProxyTarget("could not resolve proxy did").because(err)
	} else if err != nil {
		return proxyTarget{}, fmt.Errorf("resolve proxy did: %w", err)
	}
	endpoint, ok := didDocService(doc, serviceID)
	if !ok {
		return proxyTarget{}, badProxyTarget("could not resolve proxy did service url")
	}
	return proxyTarget{did: did, serviceID: serviceID, endpoint: endpoint}, nil
}

// hasNoDIDDoc reports whether err, from looking up did's document, says that
// there is none, rather than that the lookup failed. A did:web host that
// answers with any failure has no document, but a PLC directory only says so
// with a 404.
func hasNoDIDDoc(did string, err error) bool {
	var status *identity.FetchStatusError
	return errors.As(err, &status) && (status.StatusCode == http.StatusNotFound || strings.HasPrefix(did, "did:web:"))
}

func (s *Server) handleProxy(e echo.Context) error {
	method, target, ok, err := s.authorizeProxy(e)
	if !ok {
		return err
	}
	return s.forward(e, target, target.did, method)
}

// authorizeProxy returns the service a request goes to, if the session may call
// the method there. If not, ok is false, and the request has been answered.
func (s *Server) authorizeProxy(e echo.Context) (method string, target proxyTarget, ok bool, err error) {
	method, ok = xrpcMethod(e)
	if !ok {
		return "", proxyTarget{}, false, xrpc.InvalidRequest(e, "invalid xrpc method")
	}
	// Account management is never proxied, whoever is asking.
	if isProtectedMethod(method) {
		return "", proxyTarget{}, false, xrpc.Fail(e, http.StatusBadRequest, "InvalidToken", "Bad token method")
	}
	target, err = s.proxyTargetFor(e, method)
	if err != nil {
		return "", proxyTarget{}, false, s.writeProxyError(e, err)
	}
	if !s.hasRPCScope(e, target.audience(), method) {
		return "", proxyTarget{}, false, helpers.InsufficientScopeError(e, "rpc:"+method+"?aud="+url.QueryEscape(target.audience()))
	}
	return method, target, true, nil
}

// forward proxies the request to target and streams the answer back. aud and
// lxm are what the service token says, which for getFeed is not the AppView and
// the method it is sent to.
func (s *Server) forward(e echo.Context, target proxyTarget, aud, lxm string) error {
	encoding := e.Request().Header.Get("Accept-Encoding")
	if encoding == "" {
		encoding = "identity"
	}
	resp, err := s.openUpstream(e, target, aud, lxm, encoding)
	if err != nil {
		return s.writeProxyError(e, err)
	}
	defer resp.Body.Close()
	return passThrough(e, resp)
}

// proxyRoute is the route of all methods that have no handler here.
const proxyRoute = "/xrpc/*"

// withCharset adds what Express adds to a Content-Type that has no charset.
func withCharset(contentType string) string {
	lower := strings.ToLower(contentType)
	media, _, _ := strings.Cut(lower, ";")
	switch media = strings.TrimSpace(media); {
	case strings.Contains(lower, "charset"):
	case strings.HasPrefix(media, "text/"), media == "application/json", media == "application/javascript":
		return contentType + "; charset=utf-8"
	}
	return contentType
}

// passOnBuffers are larger than io.Copy's, so that more of what has arrived goes
// out in one write. Nothing waits for the rest of an answer: over a slow
// connection the client would get all of it later.
var passOnBuffers = sync.Pool{New: func() any { return new([64 << 10]byte) }}

// passThrough streams an upstream response to the client without looking at its
// body.
func passThrough(e echo.Context, resp *http.Response) error {
	header := e.Response().Header()
	copyProxyHeaders(header, resp.Header, false)
	contentType := header.Get("Content-Type")
	if contentType == "" {
		header["Content-Type"] = nil // or net/http makes one up
	} else if e.Path() != proxyRoute {
		header.Set("Content-Type", withCharset(contentType)) // the reference's handlers answer through Express
	}
	e.Response().WriteHeader(resp.StatusCode)
	buf := passOnBuffers.Get().(*[64 << 10]byte)
	_, err := io.CopyBuffer(e.Response(), resp.Body, buf[:])
	passOnBuffers.Put(buf)
	if err != nil {
		// Part of the body may be out already. Make the connection fail, as a
		// cleanly ended response would pass for a complete one. (A panic with
		// http.ErrAbortHandler would also do it, but skip the request log.)
		// What compress may still hold goes first, or writing that would set a
		// new deadline.
		client := http.NewResponseController(e.Response().Writer)
		_ = client.Flush()
		_ = client.SetWriteDeadline(time.Unix(1, 0))
	}
	return err
}

// openUpstream sends the client's request on to target, with a service token if
// the request was authenticated. Its error is a *proxyError when the service
// can't be reached or answers with an error. Otherwise the caller has to close
// the response's body.
func (s *Server) openUpstream(e echo.Context, target proxyTarget, aud, lxm, acceptEncoding string) (*http.Response, error) {
	in := e.Request()
	dest, err := target.origin()
	if err != nil {
		return nil, unreachable(err)
	}
	dest.Path, dest.RawPath, dest.RawQuery = in.URL.Path, in.URL.RawPath, in.URL.RawQuery

	var body io.Reader
	if in.Method == http.MethodPost && in.ContentLength != 0 {
		body = in.Body
		if in.ContentLength > 0 {
			body = &sentOn{in.Body, in.ContentLength}
		}
	}
	// The inbound context is carried over so a client that disconnects cancels
	// the upstream call, rather than leaving it to run until the connection is
	// eventually torn down.
	ctx := s.proxyMetricsContext(in.Context(), target.audience(), target.endpoint)
	req, err := http.NewRequestWithContext(ctx, in.Method, dest.String(), body)
	if err != nil {
		return nil, unreachable(err)
	}
	copyProxyHeaders(req.Header, in.Header, true)
	if body != nil {
		req.ContentLength = in.ContentLength
	}
	req.Header.Set("Accept-Encoding", acceptEncoding)
	req.Header.Set("User-Agent", "") // none, rather than Go's
	if signer, ok := requestSigner(e); ok {
		token, err := s.mintServiceToken(signer, aud, lxm)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return s.doUpstream(req)
}

// sentOn is an incoming request's body on its way to a service. It ends by itself after
// the bytes that the client announced.
//
// Over HTTP/1.1 net/http sends them and only then reads on, to see that there are no more.
// A service may have answered by then, and once our answer has begun, the server has closed
// the body. That read would fail, and net/http would give up the connection to the service
// with the rest of the answer.
type sentOn struct {
	io.ReadCloser
	left int64
}

func (b *sentOn) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, io.EOF
	}
	n, err := b.ReadCloser.Read(p[:min(int64(len(p)), b.left)])
	if b.left -= int64(n); b.left == 0 && err == nil {
		err = io.EOF
	}
	return n, err
}

// doUpstream sends a request to a service. Its error is as openUpstream's.
func (s *Server) doUpstream(req *http.Request) (*http.Response, error) {
	client := s.proxyHTTPClient
	if client == nil {
		client = defaultProxyHTTPClient
	}
	ctx, cancel := context.WithTimeout(req.Context(), proxyRequestTimeout)
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		cancel()
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err // without the URL, whose query is the user's business
		}
		return nil, unreachable(err)
	}
	resp.Body = cancelBody{resp.Body, cancel}
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		return nil, readUpstreamError(resp)
	}
	return resp, nil
}

// cancelBody is a body that ends its request's time limit when it is closed.
type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b cancelBody) Close() error {
	defer b.cancel()
	return b.ReadCloser.Close()
}

// mintServiceToken signs a token that lets the holder act as signer's account
// for the method lxm at the service aud, for a minute.
func (s *Server) mintServiceToken(signer tokenSigner, aud, lxm string) (string, error) {
	now := int(time.Now().Unix())
	return s.signTokenAs(signer, aud, lxm, now, now+60)
}

var serviceTokenHeader = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256K","typ":"JWT"}`))

type serviceClaims struct {
	Aud string `json:"aud"`
	Exp int    `json:"exp"`
	Iat int    `json:"iat"`
	Iss string `json:"iss"`
	Jti string `json:"jti"`
	Lxm string `json:"lxm,omitempty"`
}

// signTokenAs signs a token as signer's account, with times in seconds. An
// empty lxm leaves the claim out. The header has what the reference's has:
// verifiers go by alg, and by the issuer's DID document for the curve.
func (s *Server) signTokenAs(signer tokenSigner, aud, lxm string, iat, exp int) (string, error) {
	// this is a little dumb. i should probably figure out a better way to do this, and use
	// a single way of creating/signing jwts throughout the pds. kinda limited here because
	// im using the atproto crypto lib for this though. will come back to it
	payload, err := json.Marshal(serviceClaims{aud, exp, iat, signer.did, uuid.NewString(), lxm})
	if err != nil {
		return "", err
	}
	input := serviceTokenHeader + "." + base64.RawURLEncoding.EncodeToString(payload)
	key, err := s.signingKeys.of(signer.did, signer.key)
	if err != nil {
		return "", fmt.Errorf("load signing key: %w", err)
	}
	sig, err := key.HashAndSign([]byte(input))
	if err != nil {
		return "", fmt.Errorf("sign service token: %w", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Forward only representation and ATProto protocol headers across the proxy boundary.
func copyProxyHeaders(dst, src http.Header, request bool) {
	hopByHop := make(map[string]bool)
	for name, values := range src {
		if strings.EqualFold(name, "Connection") {
			for _, value := range values {
				for _, token := range strings.Split(value, ",") {
					hopByHop[strings.ToLower(strings.TrimSpace(token))] = true
				}
			}
		}
	}
	for name, values := range src {
		name = strings.ToLower(name)
		if hopByHop[name] {
			continue
		}
		allowed := false
		switch name {
		case "content-type", "content-encoding", "content-length":
			allowed = true
		case "accept-encoding", "accept-language", "atproto-accept-labelers", "x-bsky-topics":
			allowed = request
		case "content-language", "atproto-repo-rev", "atproto-content-labelers", "retry-after":
			allowed = !request
		default:
			allowed = request && strings.HasPrefix(name, "x-atproto-")
		}
		if allowed {
			dst[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
		}
	}
}
