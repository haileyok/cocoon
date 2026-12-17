package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/google/uuid"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	secp256k1secec "gitlab.com/yawning/secp256k1-voi/secec"
)

// badProxyTargetError is a proxy target the client got wrong: a missing or
// malformed atproto-proxy header, or a service its DID document does not have.
type badProxyTargetError struct{ msg string }

func (e *badProxyTargetError) Error() string { return e.msg }

func (s *Server) getAtprotoProxyEndpointFromRequest(e echo.Context) (string, string, string, error) {
	svc := e.Request().Header.Get("atproto-proxy")
	if svc == "" && s.config.FallbackProxy != "" {
		svc = s.config.FallbackProxy
	}

	// did#serviceId, as the reference PDS's parseProxyHeader requires.
	svcPts := strings.Split(svc, "#")
	if len(svcPts) != 2 || svcPts[1] == "" || strings.Contains(svc, " ") {
		return "", "", "", &badProxyTargetError{"invalid service header"}
	}
	if _, err := syntax.ParseDID(svcPts[0]); err != nil {
		return "", "", "", &badProxyTargetError{"invalid service header: " + err.Error()}
	}

	svcDid := svcPts[0]
	svcId := "#" + svcPts[1]

	doc, err := s.passport.FetchDoc(e.Request().Context(), svcDid)
	if err != nil {
		return "", "", "", err
	}

	var endpoint string
	for _, s := range doc.Service {
		if s.Id == svcId {
			endpoint = s.ServiceEndpoint
		}
	}
	if endpoint == "" {
		return "", "", "", &badProxyTargetError{"could not resolve proxy did service url"}
	}

	return endpoint, svcDid, svc, nil
}

// proxyTargetError answers a failed getAtprotoProxyEndpointFromRequest. A
// client's mistake gets a 400, as in the reference PDS, and only a debug log;
// a failure to resolve the service DID is ours to look into.
func (s *Server) proxyTargetError(e echo.Context, logger *slog.Logger, err error) error {
	attrs := []any{
		"path", e.Request().URL.Path,
		"atproto_proxy", e.Request().Header.Get("atproto-proxy"),
		"error", err,
	}
	var bad *badProxyTargetError
	if errors.As(err, &bad) {
		logger.Debug("bad atproto proxy target", attrs...)
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "InvalidRequest", "message": bad.msg})
	}
	logger.Error("could not resolve atproto proxy service", attrs...)
	return helpers.ServerError(e, nil)
}

func (s *Server) handleProxy(e echo.Context) error {
	logger := s.logger.With("name", "handleProxy")

	repo, isAuthed := e.Get("repo").(*models.RepoActor)

	method, ok := xrpcMethod(e)
	if !ok {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "invalid xrpc method"})
	}
	// Account management is never proxied, whoever is asking.
	if isProtectedMethod(method) {
		return e.JSON(400, map[string]string{"error": "InvalidToken", "message": "Bad token method"})
	}
	pts := []string{"", "xrpc", method}

	endpoint, svcDid, audience, err := s.getAtprotoProxyEndpointFromRequest(e)
	if err != nil {
		return s.proxyTargetError(e, logger, err)
	}
	// Authorize the selected DID#service, while retaining the bare DID in
	// the outgoing service token for compatibility with upstream services.
	if !s.hasRPCScope(e, audience, pts[2]) {
		return helpers.InsufficientScopeError(e, "rpc:"+pts[2]+"?aud="+url.QueryEscape(audience))
	}

	requrl := e.Request().URL
	requrl.Host = strings.TrimPrefix(endpoint, "https://")
	requrl.Scheme = "https"

	body := e.Request().Body
	if e.Request().Method == "GET" {
		body = nil
	}

	// The inbound context is carried over so a client that disconnects cancels
	// the upstream call, rather than leaving it to run until the connection is
	// eventually torn down.
	ctx := s.proxyMetricsContext(e.Request().Context(), audience, endpoint)
	req, err := http.NewRequestWithContext(ctx, e.Request().Method, requrl.String(), body)
	if err != nil {
		return err
	}

	copyProxyHeaders(req.Header, e.Request().Header, true)
	if req.Header.Get("Accept-Encoding") == "" {
		req.Header.Set("Accept-Encoding", "identity")
	}
	if body != nil {
		req.ContentLength = e.Request().ContentLength
	}

	if isAuthed {
		// this is a little dumb. i should probably figure out a better way to do this, and use
		// a single way of creating/signing jwts throughout the pds. kinda limited here because
		// im using the atproto crypto lib for this though. will come back to it

		header := map[string]string{
			"alg": "ES256K",
			"crv": "secp256k1",
			"typ": "JWT",
		}
		hj, err := json.Marshal(header)
		if err != nil {
			logger.Error("error marshaling header", "error", err)
			return helpers.ServerError(e, nil)
		}

		encheader := strings.TrimRight(base64.RawURLEncoding.EncodeToString(hj), "=")

		// When proxying app.bsky.feed.getFeed the token is actually issued for the
		// underlying feed generator and the app view passes it on. This allows the
		// getFeed implementation to pass in the desired lxm and aud for the token
		// and then just delegate to the general proxying logic
		lxm, proxyTokenLxmExists := e.Get("proxyTokenLxm").(string)
		if !proxyTokenLxmExists || lxm == "" {
			lxm = pts[2]
		}
		aud, proxyTokenAudExists := e.Get("proxyTokenAud").(string)
		if !proxyTokenAudExists || aud == "" {
			aud = svcDid
		}

		now := time.Now().UTC()
		payload := map[string]any{
			"iss": repo.Repo.Did,
			"aud": aud,
			"lxm": lxm,
			"jti": uuid.NewString(),
			"iat": now.Unix(),
			"exp": now.Add(1 * time.Minute).Unix(),
		}
		pj, err := json.Marshal(payload)
		if err != nil {
			logger.Error("error marashaling payload", "error", err)
			return helpers.ServerError(e, nil)
		}

		encpayload := strings.TrimRight(base64.RawURLEncoding.EncodeToString(pj), "=")

		input := fmt.Sprintf("%s.%s", encheader, encpayload)
		hash := sha256.Sum256([]byte(input))

		sk, err := secp256k1secec.NewPrivateKey(repo.SigningKey)
		if err != nil {
			logger.Error("can't load private key", "error", err)
			return err
		}

		R, S, _, err := sk.SignRaw(rand.Reader, hash[:])
		if err != nil {
			logger.Error("error signing", "error", err)
		}

		rBytes := R.Bytes()
		sBytes := S.Bytes()

		rPadded := make([]byte, 32)
		sPadded := make([]byte, 32)
		copy(rPadded[32-len(rBytes):], rBytes)
		copy(sPadded[32-len(sBytes):], sBytes)

		rawsig := append(rPadded, sPadded...)
		encsig := strings.TrimRight(base64.RawURLEncoding.EncodeToString(rawsig), "=")
		token := fmt.Sprintf("%s.%s", input, encsig)

		req.Header.Set("authorization", "Bearer "+token)
	} else {
		req.Header.Del("authorization")
	}

	client := s.proxyHTTPClient
	if client == nil {
		client = defaultProxyHTTPClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	copyProxyHeaders(e.Response().Header(), resp.Header, false)

	return e.Stream(resp.StatusCode, e.Response().Header().Get("content-type"), resp.Body)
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
