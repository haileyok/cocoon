package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
	secp256k1secec "gitlab.com/yawning/secp256k1-voi/secec"
)

// wholeServiceAuthExp drops the fraction from getServiceAuth's exp. The lexicon
// says it is an integer and the reference refuses a fraction, but cocoon has
// accepted one since 5f0d713, for clients that send it.
func wholeServiceAuthExp(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		q := e.Request().URL.Query()
		if whole, fraction, ok := strings.Cut(q.Get("exp"), "."); ok && strings.Trim(fraction, "0123456789") == "" {
			q.Set("exp", whole)
			xrpc.SetQuery(e, q.Encode())
		}
		return next(e)
	}
}

func (s *Server) handleServerGetServiceAuth(e echo.Context) error {
	logger := s.logger.With("name", "handleServerGetServiceAuth")

	params, err := xrpc.GetParams(e, "com.atproto.server.getServiceAuth")
	if err != nil {
		return err
	}
	aud, lxm, exp := params.String("aud"), params.String("lxm"), int64(params.Int("exp"))

	if !s.hasRPCScope(e, aud, lxm) {
		asked := lxm
		if asked == "" {
			asked = "*"
		}
		return helpers.InsufficientScopeError(e, "rpc:"+asked+"?aud="+url.QueryEscape(aud))
	}

	if !validServiceAuthAudience(aud) {
		return xrpc.ErrInvalidRequest("aud must be a valid atproto DID or did#serviceId reference")
	}

	// As in the reference PDS, a taken-down account may only mint the token it
	// needs to create its account elsewhere.
	if e.Get("takendownSession") == true && lxm != "com.atproto.server.createAccount" {
		return xrpc.ErrInvalidToken("Bad token scope")
	}

	if e.Get("credentialKind") == credentialAppPassword && isPrivilegedMethod(lxm) && requestSession(e).Scope != appPassPrivilegedScope {
		return xrpc.ErrInvalidRequest("insufficient access to request a service auth token for the following method: " + lxm)
	}

	now := time.Now().Unix()
	badExpiration := func(message string) error {
		return xrpc.NewError(http.StatusBadRequest, "BadExpiration", message)
	}
	switch {
	case exp == 0:
		exp = now + 60 // default
	case exp < now:
		return badExpiration("expiration is in past")
	case exp > now+60*60:
		return badExpiration("cannot request a token with an expiration more than an hour in the future")
	case lxm == "" && exp > now+60:
		return badExpiration("cannot request a method-less token with an expiration more than a minute in the future")
	}

	if isProtectedMethod(lxm) {
		return xrpc.ErrInvalidRequest("cannot request a service auth token for the following protected method: " + lxm)
	}

	// The reference makes the next two. A token for this method would let its
	// holder make tokens for any other.
	if strings.EqualFold(lxm, "com.atproto.server.getServiceAuth") {
		return xrpc.ErrInvalidRequest("may not generate auth tokens recursively")
	}

	// A createAccount token proves control of the DID to the PDS an account
	// is moving to. This PDS already hosts the account, so a token for it
	// has no legitimate use and would only let the holder impersonate the
	// account owner at signup.
	if audDid, _, _ := strings.Cut(aud, "#"); audDid == s.config.Did && strings.EqualFold(lxm, "com.atproto.server.createAccount") {
		return xrpc.ErrInvalidRequest("may not generate createAccount tokens for this server")
	}

	repo := e.Get("repo").(*models.RepoActor)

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

	payload := map[string]any{
		"iss": repo.Repo.Did,
		"aud": aud,
		"jti": uuid.NewString(),
		"exp": exp,
		"iat": now,
	}
	if lxm != "" {
		payload["lxm"] = lxm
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
		return helpers.ServerError(e, nil)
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

	return e.JSON(200, map[string]string{
		"token": token,
	})
}

// validServiceAuthAudience reports whether aud is a DID of a method that
// atproto uses, or a reference to a service in such a DID's document
// (isAtprotoDid and isAtprotoDidRefAbsolute in the reference's packages/did).
// The original string stays in use, for exact OAuth grant matching and for the
// signed claim.
func validServiceAuthAudience(aud string) bool {
	did, fragment, hasFragment := strings.Cut(aud, "#")
	if !isAtprotoDid(did) || hasFragment && fragment == "" {
		return false
	}
	// RFC 3986 section 3.5: fragment = *(pchar / "/" / "?").
	// PathUnescape validates percent triplets without normalizing the audience.
	if _, err := url.PathUnescape(fragment); err != nil {
		return false
	}
	for i := 0; i < len(fragment); i++ {
		c := fragment[i]
		if c == '%' {
			i += 2
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("-._~!$&'()*+,;=:@/?", rune(c)) {
			continue
		}
		return false
	}
	return true
}

// isAtprotoDid reports whether did is a did:plc, or a did:web without a path
// and, unless it is localhost's, without a port.
func isAtprotoDid(did string) bool {
	if id, ok := strings.CutPrefix(did, "did:plc:"); ok {
		return len(id) == 24 && strings.Trim(id, "abcdefghijklmnopqrstuvwxyz234567") == ""
	}
	host, ok := strings.CutPrefix(did, "did:web:")
	if _, err := atmos.ParseDID(did); err != nil || !ok || strings.Contains(host, ":") {
		return false
	}
	if port, ok := strings.CutPrefix(host, "localhost%3A"); ok {
		n, err := strconv.ParseUint(port, 10, 16)
		return err == nil && n > 0
	}
	return !strings.Contains(host, "%")
}
