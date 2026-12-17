package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/google/uuid"
	"github.com/haileyok/cocoon/internal/helpers"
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
			r := *e.Request()
			u := *r.URL
			u.RawQuery = q.Encode()
			r.URL = &u
			e.SetRequest(&r)
		}
		return next(e)
	}
}

type ServerGetServiceAuthRequest struct {
	Aud string `query:"aud" validate:"required"`
	// exp should be a float, as some clients will send a non-integer expiration
	Exp float64 `query:"exp"`
	Lxm string  `query:"lxm"`
}

func (s *Server) handleServerGetServiceAuth(e echo.Context) error {
	logger := s.logger.With("name", "handleServerGetServiceAuth")

	var req ServerGetServiceAuthRequest
	if err := bindQuery(e, &req); err != nil {
		logger.Error("could not bind service auth request", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := e.Validate(req); err != nil || !validServiceAuthAudience(req.Aud) {
		return helpers.InputError(e, nil)
	}

	// As in the reference PDS, a taken-down account may only mint the token it
	// needs to create its account elsewhere.
	if e.Get("takendownSession") == true && req.Lxm != "com.atproto.server.createAccount" {
		return e.JSON(400, map[string]string{"error": "InvalidToken", "message": "Bad token scope"})
	}

	if e.Get("credentialKind") == credentialAppPassword && isPrivilegedMethod(req.Lxm) && requestSession(e).Scope != appPassPrivilegedScope {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "insufficient access to request a service auth token for the following method: " + req.Lxm})
	}

	if !s.hasRPCScope(e, req.Aud, req.Lxm) {
		lxm := req.Lxm
		if lxm == "" {
			lxm = "*"
		}
		return helpers.InsufficientScopeError(e, "rpc:"+lxm+"?aud="+url.QueryEscape(req.Aud))
	}

	exp := int64(req.Exp)
	now := time.Now().Unix()
	if exp == 0 {
		exp = now + 60 // default
	}

	if req.Lxm != "" {
		if _, err := atmos.ParseNSID(req.Lxm); err != nil {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "lxm must be a valid NSID"})
		}
		if isProtectedMethod(req.Lxm) {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "cannot request a service auth token for the following protected method: " + req.Lxm})
		}
	}

	if req.Lxm == "com.atproto.server.getServiceAuth" {
		return helpers.InputError(e, to.StringPtr("may not generate auth tokens recursively"))
	}

	// A createAccount token proves control of the DID to the PDS an account
	// is moving to. This PDS already hosts the account, so a token for it
	// has no legitimate use and would only let the holder impersonate the
	// account owner at signup.
	if audDid, _, _ := strings.Cut(req.Aud, "#"); audDid == s.config.Did && req.Lxm == "com.atproto.server.createAccount" {
		return helpers.InputError(e, to.StringPtr("may not generate createAccount tokens for this server"))
	}

	var maxExp int64
	if req.Lxm != "" {
		maxExp = now + (60 * 60)
	} else {
		maxExp = now + 60
	}
	if exp > maxExp {
		return helpers.InputError(e, to.StringPtr("expiration too big. smoller please"))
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
		"aud": req.Aud,
		"jti": uuid.NewString(),
		"exp": exp,
		"iat": now,
	}
	if req.Lxm != "" {
		payload["lxm"] = req.Lxm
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

// Service-auth audiences may name a service fragment, unlike account DIDs.
// Keep the original string for exact OAuth grant matching and the signed claim.
func validServiceAuthAudience(aud string) bool {
	did, fragment, hasFragment := strings.Cut(aud, "#")
	if _, err := atmos.ParseDID(did); err != nil {
		return false
	}
	if !hasFragment {
		return true
	}
	if fragment == "" {
		return false
	}
	// RFC 3986 section 3.5: fragment = *(pchar / "/" / "?"). Indigo's
	// ParseDID intentionally excludes fragments; it has no DID-reference parser.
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
