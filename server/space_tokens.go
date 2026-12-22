package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/bluesky-social/gttp"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm/clause"
)

// Space token, request signature and service auth verification, following
// the reference PDS's auth-verifier.ts at bluesky-social/atproto d4def6e9.

// fetchDidDoc resolves a DID document, bypassing any cache when fresh is set.
func (s *Server) fetchDidDoc(ctx context.Context, did string, fresh bool) (*identity.DidDoc, error) {
	if fresh {
		ctx = context.WithValue(ctx, "skip-cache", true)
	}
	return s.passport.FetchDoc(ctx, did)
}

// didDocKey returns the did:key of a DID document's verification method
// (keyID without '#', e.g. "atproto"). It applies the controller rule of
// identity.ParseAtprotoIdentity: a method counts only when its controller is
// the document's DID (which FetchDidDoc has checked is the DID asked for),
// and one with another controller does not hide a later method with the same
// id. Its id matching and key-type handling still differ from that parser's.
func didDocKey(doc *identity.DidDoc, keyID string) (string, bool) {
	for _, vm := range doc.VerificationMethods {
		if (vm.Id == "#"+keyID || vm.Id == doc.Id+"#"+keyID) && vm.Controller == doc.Id {
			pub, err := space.ParseDIDKey("did:key:" + vm.PublicKeyMultibase)
			if err != nil {
				return "", false
			}
			return pub.DIDKey(), true
		}
	}
	return "", false
}

// didDocService returns a DID document's service endpoint by id (without '#').
func didDocService(doc *identity.DidDoc, id string) (string, bool) {
	for _, svc := range doc.Service {
		if svc.Id == "#"+id || svc.Id == doc.Id+"#"+id {
			// As the reference's getServiceEndpoint, only a valid http(s) URL.
			u, err := url.Parse(svc.ServiceEndpoint)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return "", false
			}
			return svc.ServiceEndpoint, true
		}
	}
	return "", false
}

// resolveSpaceKey resolves the key a space token's issuer signs with: its
// #atproto key, like any other account's.
func (s *Server) resolveSpaceKey(ctx context.Context) space.SigningKeyFunc {
	return func(iss string, fresh bool) (string, error) {
		doc, err := s.fetchDidDoc(ctx, iss, fresh)
		if limited := tooManyFetches(err); limited != nil {
			return "", limited
		} else if err != nil {
			// When the resolver rejects a document for another DID, the
			// reference's resolveSpaceKey throws and its verifySpaceToken
			// answers BadJwt ("Invalid <type> token: ..."). Returned as is,
			// verifySpaceToken does the same here. BadJwtIss stays for the
			// rest.
			// The same goes for a document that is too large.
			var mismatch *identity.DidDocIdMismatchError
			if errors.As(err, &mismatch) {
				return "", err
			}
			if errors.Is(err, gttp.ErrResponseTooLarge) {
				return "", errors.New("Response too large")
			}
			return "", errAuthRequired("BadJwtIss", "could not resolve DID: %s", iss)
		}
		didKey, ok := didDocKey(doc, "atproto")
		if !ok {
			return "", errAuthRequired("BadJwtIss", "missing or bad key (#atproto) in did doc: %s", iss)
		}
		return didKey, nil
	}
}

// verifySpaceToken verifies a space token, mapping every failure to a 401.
func (s *Server) verifySpaceToken(ctx context.Context, typ space.TokenType, jwt string) (*space.Token, error) {
	opts := space.VerifyTokenOpts{GetSigningKey: s.resolveSpaceKey(ctx)}
	if !space.TokenSpecs[typ].SingleUse {
		opts.Good = s.credentialSigs
	}
	tok, err := space.VerifySpaceToken(typ, jwt, opts)
	if err != nil {
		var xe *xrpc.Error
		if errors.As(err, &xe) {
			return nil, xe
		}
		var te *space.TokenError
		if errors.As(err, &te) {
			return nil, errAuthRequired(te.Code, "%s", te.Message)
		}
		return nil, errAuthRequired("BadJwt", "Invalid %s token: %v", typ, err)
	}
	return tok, nil
}

// verifyRequestSignature checks the signature on a request presenting a
// space credential, by the credential's bound key.
func (s *Server) verifyRequestSignature(e echo.Context, keyID string) error {
	if err := space.VerifyCredentialSig(e.Request().Header, keyID, s.requestSigs); err != nil {
		return errAuthRequired("BadSpaceSignature", "%s", err.Error())
	}
	return nil
}

// verifySpaceCredentialRequest verifies a request presenting a space
// credential: the credential, the request signature by its bound key, and
// that it has not been revoked. Handlers check the space and audience.
func (s *Server) verifySpaceCredentialRequest(e echo.Context) (*spaceCredentialAuth, error) {
	setAuthHeaders(e)
	ctx := s.limitFetches(e)
	scheme, jwt, err := parseAuthorization(e.Request())
	if err != nil {
		return nil, err
	}
	if scheme != space.CredentialScheme || jwt == "" {
		return nil, errAuthRequired("MissingJwt", "missing space credential")
	}
	tok, err := s.verifySpaceToken(ctx, space.TokenCredential, jwt)
	if err != nil {
		return nil, err
	}
	ref, err := space.ParseRef(tok.Payload.Sub)
	if err != nil {
		return nil, errAuthRequired("BadJwtSub", "space token subject is not a space URI: %s", tok.Payload.Sub)
	}
	if tok.Payload.Iss != ref.Authority {
		return nil, errAuthRequired("BadJwtIss", "space credential issuer is not the space authority")
	}
	audience := e.Request().Header.Get(space.HeaderSpaceAudience)
	if _, err := atmos.ParseDID(audience); err != nil {
		return nil, errAuthRequired("BadSpaceSignature", "missing or invalid space audience DID")
	}
	if err := s.verifyRequestSignature(e, tok.Payload.Cnf.Kid); err != nil {
		return nil, err
	}
	revoked, err := s.isSpaceCredentialRevoked(ctx, ref.String(), tok.Payload.Jti)
	if err != nil {
		return nil, err
	}
	if revoked {
		return nil, errAuthRequired("CredentialRevoked", "space credential has been revoked")
	}
	return &spaceCredentialAuth{Space: ref.String(), Audience: audience, Issuer: ref.Authority, Jti: tok.Payload.Jti, Exp: tok.Payload.Exp, KeyID: tok.Payload.Cnf.Kid}, nil
}

type delegationAuth struct {
	userDid string
	space   string
}

// verifyDelegationToken verifies a delegation token presented in a
// authorizeSpaceSync request body: the token, its audience, and single use.
// The token arrives in the body rather than as the request's authorization,
// so a bad one is an invalid request (InvalidDelegationToken), not an auth
// failure.
func (s *Server) verifyDelegationToken(ctx context.Context, jwt string) (*delegationAuth, error) {
	d, err := func() (*delegationAuth, error) {
		tok, err := s.verifySpaceToken(ctx, space.TokenDelegation, jwt)
		if err != nil {
			return nil, err
		}
		ref, err := space.ParseRef(tok.Payload.Sub)
		if err != nil {
			return nil, errAuthRequired("BadJwtSub", "space token subject is not a space URI: %s", tok.Payload.Sub)
		}
		// This host answers for many authorities, so the audience is derived
		// from the subject: a token minted for one authority can't be used at
		// another.
		if tok.Payload.Aud != ref.HostAud() {
			return nil, errAuthRequired("BadJwtAudience", "delegation token audience does not match the space authority")
		}
		if _, err := atmos.ParseDID(tok.Payload.Iss); err != nil {
			return nil, errAuthRequired("BadJwtIss", "delegation token issuer is not a DID")
		}
		unique, err := s.useSpaceTokenOnce(ctx, "delegation", tok.Payload.Iss, tok.Payload.Jti, tok.Payload.Exp)
		if err != nil {
			return nil, err
		}
		if !unique {
			return nil, errAuthRequired("JwtReplayed", "delegation token has already been used")
		}
		return &delegationAuth{userDid: tok.Payload.Iss, space: ref.String()}, nil
	}()
	var xe *xrpc.Error
	if errors.As(err, &xe) && xe.Status == 401 {
		return nil, errInvalid("InvalidDelegationToken", "%s", xe.Message)
	}
	return d, err
}

// jtiSweepIntervalSec is how often useSpaceTokenOnce deletes expired jtis.
const jtiSweepIntervalSec = 30

// useSpaceTokenOnce records a single-use token's jti until it expires,
// reporting false if it was already used.
func (s *Server) useSpaceTokenOnce(ctx context.Context, kind, iss, jti string, exp int64) (bool, error) {
	db := s.db.Client().WithContext(ctx)
	now := time.Now().Unix()
	// Sweep expired jtis at most every jtiSweepInterval. Each sweep is a
	// write transaction; run on every token use, it queued behind and
	// blocked other writers. Keeping an expired row a little longer changes
	// nothing: callers reject an expired token before they get here.
	if last := s.jtiSweptAt.Load(); now-last >= jtiSweepIntervalSec && s.jtiSweptAt.CompareAndSwap(last, now) {
		if err := db.Where("expires_at < ?", now-space.ClockSkewSec).Delete(&models.SpaceUsedJti{}).Error; err != nil {
			s.jtiSweptAt.Store(last)
			return false, err
		}
	}
	res := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&models.SpaceUsedJti{Namespace: kind + ":" + iss, Jti: jti, ExpiresAt: exp})
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

// Revocations, kept for a credential's maximum lifetime plus clock skew at
// both ends.
func (s *Server) addRevokedSpaceCredentials(ctx context.Context, spaceURI string, jtis []string) error {
	exp := time.Now().Add(time.Duration(space.CredentialMaxAgeSec+2*space.ClockSkewSec) * time.Second).UTC().Format(time.RFC3339Nano)
	db := s.db.Client().WithContext(ctx)
	for _, jti := range jtis {
		if err := db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&models.RevokedSpaceCredential{Space: spaceURI, Jti: jti, ExpiresAt: exp}).Error; err != nil {
			return err
		}
	}
	return db.Where("expires_at <= ?", time.Now().UTC().Format(time.RFC3339Nano)).Delete(&models.RevokedSpaceCredential{}).Error
}

func (s *Server) isSpaceCredentialRevoked(ctx context.Context, spaceURI, jti string) (bool, error) {
	rows, err := s.db.ReadAll(ctx, revokedCredentialQuery, spaceURI, jti, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	return rows.Len() > 0, nil
}

var revokedCredentialQuery = sqliteread.NewQuery("SELECT 1 FROM revoked_space_credentials WHERE space = ? AND jti = ? AND expires_at > ?")

// mintServiceAuth signs a service auth JWT as iss.
func mintServiceAuth(key atcrypto.PrivateKey, iss, aud, lxm string, ttl time.Duration) (string, error) {
	alg, err := space.JWTAlg(key)
	if err != nil {
		return "", err
	}
	now := time.Now()
	hb, _ := json.Marshal(map[string]string{"typ": "JWT", "alg": alg})
	pb, _ := json.Marshal(map[string]any{"iat": now.Unix(), "iss": iss, "aud": aud, "exp": now.Add(ttl).Unix(), "lxm": lxm, "jti": nextTID("")})
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sig, err := key.HashAndSign([]byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

type serviceAuthClaims struct {
	Iss string `json:"iss"`
	Aud string `json:"aud"`
	Exp int64  `json:"exp"`
	Lxm string `json:"lxm"`
}

// spaceServiceAuth is the auth middleware of a method that takes service auth.
// Its handler gets the claims from serviceAuthOf, and has to check the audience.
func (s *Server) spaceServiceAuth(lxm string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(e echo.Context) error {
			claims, err := s.verifyServiceAuth(e, lxm)
			if err != nil {
				return xrpc.Write(e, err)
			}
			e.Set("serviceAuth", claims)
			return next(e)
		}
	}
}

func serviceAuthOf(e echo.Context) *serviceAuthClaims {
	return e.Get("serviceAuth").(*serviceAuthClaims)
}

// verifyServiceAuth verifies a service auth JWT for a method, leaving the
// audience to the caller. The issuer may carry a service fragment.
func (s *Server) verifyServiceAuth(e echo.Context, lxm string) (*serviceAuthClaims, error) {
	setAuthHeaders(e)
	ctx := s.limitFetches(e)
	scheme, jwt, err := parseAuthorization(e.Request())
	if err != nil {
		return nil, err
	}
	if scheme != schemeBearer || jwt == "" {
		return nil, errAuthRequired("MissingJwt", "missing jwt")
	}
	// This gives the reference's answer to a bad token. What follows is older,
	// stricter about types, and reads the claims the handlers go by.
	if _, err := parseServiceToken(jwt, lxm); err != nil {
		return nil, err
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return nil, errAuthRequired("BadJwt", "poorly formatted jwt")
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, errAuthRequired("BadJwt", "poorly formatted jwt")
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	var claims serviceAuthClaims
	if json.Unmarshal(hb, &header) != nil || json.Unmarshal(pb, &claims) != nil {
		return nil, errAuthRequired("BadJwt", "poorly formatted jwt")
	}
	switch header.Typ {
	case "at+jwt", "refresh+jwt", "dpop+jwt":
		return nil, errAuthRequired("BadJwtType", "Invalid jwt type %q", header.Typ)
	}
	if time.Now().Unix() > claims.Exp {
		return nil, errAuthRequired("JwtExpired", "jwt expired")
	}
	if claims.Lxm != lxm {
		return nil, errAuthRequired("BadJwtLexiconMethod", "bad jwt lexicon method (\"lxm\"). must match: %s", lxm)
	}
	// Cheap checks first, as in validateServiceAuth: an alg no issuer key can
	// have, or an issuer that is not a lowercase DID, is refused unresolved.
	if header.Alg != "ES256" && header.Alg != "ES256K" {
		return nil, errAuthRequired("BadJwtSignature", "could not verify jwt signature")
	}
	did, frag, _ := strings.Cut(claims.Iss, "#")
	if validServiceAuthIssuer(did) != nil {
		return nil, errAuthRequired("BadJwtIss", "jwt iss is not a valid did")
	}
	keyID := "atproto"
	if frag == "atproto_labeler" {
		keyID = "atproto_label"
	}
	input := []byte(parts[0] + "." + parts[1])
	key := func(fresh bool) (atcrypto.PublicKey, error) {
		doc, err := s.fetchDidDoc(ctx, did, fresh)
		if limited := tooManyFetches(err); limited != nil {
			return nil, limited
		} else if errors.Is(err, gttp.ErrResponseTooLarge) {
			return nil, fmt.Errorf("resolving the issuer of a service token: %w", err) // a 500, as in the reference
		} else if err != nil {
			return nil, errAuthRequired("", "could not resolve iss did")
		}
		didKey, ok := didDocKey(doc, keyID)
		if !ok {
			return nil, errAuthRequired("", "missing or bad key in did doc")
		}
		pub, err := space.ParseDIDKey(didKey)
		if err != nil {
			return nil, errAuthRequired("", "missing or bad key in did doc")
		}
		return pub, nil
	}
	// As in verifyServiceAuthSignature: the cached key first, then, once and
	// within serviceAuthRefresh's bound, a freshly fetched one if it differs.
	// An alg that does not match the cached key also gets the retry, since the
	// issuer may have rotated to a key on the other curve.
	pub, err := key(false)
	if err != nil {
		return nil, err
	}
	mismatch := verifyServiceAuthWithKey(pub, header.Alg, input, sig)
	if mismatch == nil {
		return &claims, nil
	}
	if s.serviceAuthRefresh.take(did, time.Now()) {
		fresh, err := key(true)
		if err != nil {
			return nil, err
		}
		if !fresh.Equal(pub) {
			mismatch = verifyServiceAuthWithKey(fresh, header.Alg, input, sig)
		}
		if mismatch == nil {
			return &claims, nil
		}
	}
	return nil, mismatch
}

// resolveServiceEndpoint resolves a service identifier (a DID with an
// optional fragment) to its endpoint. A bare DID names an account, served by
// its PDS. A space authority is reached at its PDS like any other account.
func (s *Server) resolveServiceEndpoint(ctx context.Context, service string) (string, bool) {
	did, frag, _ := strings.Cut(service, "#")
	doc, err := s.fetchDidDoc(ctx, did, false)
	if err != nil {
		s.logger.Warn("could not resolve service did", "service", service, "error", err)
		return "", false
	}
	if frag != "" {
		return didDocService(doc, frag)
	}
	return didDocService(doc, "atproto_pds")
}

// notifyTarget is a resolved endpoint with service auth headers to reach it.
type notifyTarget struct {
	endpoint string
	headers  map[string]string
}

// resolveNotifyTarget resolves a target and mints service auth from iss (a
// local account) to it, addressed to the service identifier as published.
func (s *Server) resolveNotifyTarget(ctx context.Context, iss, service, lxm string) (*notifyTarget, error) {
	ep, ok := s.resolveServiceEndpoint(ctx, service)
	if !ok {
		return nil, nil
	}
	repo, err := s.getRepoActorByDid(ctx, iss)
	if err != nil {
		return nil, err
	}
	key, err := s.accountSigner(repo.Repo)
	if err != nil {
		return nil, err
	}
	tok, err := mintServiceAuth(key, iss, service, lxm, time.Minute)
	if err != nil {
		return nil, err
	}
	return &notifyTarget{endpoint: ep, headers: map[string]string{"Authorization": "Bearer " + tok}}, nil
}

var errNoTarget = fmt.Errorf("could not resolve target")
