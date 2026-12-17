package server

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/password"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type ComAtprotoServerCreateAccountRequest struct {
	Email      string  `json:"email" validate:"required,email"`
	Handle     string  `json:"handle" validate:"required,atproto-handle"`
	Did        *string `json:"did" validate:"omitempty,atproto-did"`
	Password   string  `json:"password" validate:"required"`
	InviteCode string  `json:"inviteCode" validate:"omitempty"`
	// RecoveryKey is an optional did:key that is placed FIRST in the genesis
	// PLC operation's rotationKeys, before the PDS's own rotation key, so its
	// holder outranks the PDS for identity recovery.
	RecoveryKey string `json:"recoveryKey" validate:"omitempty"`
	// AlsoKnownAs are extra https URIs published in the genesis PLC
	// operation after the at:// handle, such as an ident.link declaration
	// that the account is an agent of a principal
	// (https://ident.link/agent-of/<did>). Only for a new did:plc: an
	// account bringing its own DID publishes its own document.
	AlsoKnownAs []string `json:"alsoKnownAs" validate:"omitempty"`
}

type ComAtprotoServerCreateAccountResponse struct {
	AccessJwt  string `json:"accessJwt"`
	RefreshJwt string `json:"refreshJwt"`
	Handle     string `json:"handle"`
	Did        string `json:"did"`
}

func (s *Server) handleCreateAccount(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleServerCreateAccount")

	var request ComAtprotoServerCreateAccountRequest

	if err := e.Bind(&request); err != nil {
		logger.Error("error receiving request", "endpoint", "com.atproto.server.createAccount", "error", err)
		return helpers.ServerError(e, nil)
	}

	request.Handle = strings.ToLower(request.Handle)
	request.Email = normalizeEmail(request.Email)

	// The validator's email rule has no length bound, and no mailbox has an
	// address longer than maxEmailBytes.
	if len(request.Email) > maxEmailBytes {
		return helpers.InputError(e, to.StringPtr("InvalidEmail"))
	}

	if err := e.Validate(request); err != nil {
		logger.Error("error validating request", "endpoint", "com.atproto.server.createAccount", "error", err)

		var verr ValidationError
		if errors.As(err, &verr) {
			if verr.Field == "Email" {
				// TODO: what is this supposed to be? `InvalidEmail` isn't listed in doc
				return helpers.InputError(e, to.StringPtr("InvalidEmail"))
			}

			if verr.Field == "Handle" {
				return helpers.InputError(e, to.StringPtr("InvalidHandle"))
			}

			if verr.Field == "Password" {
				return helpers.InputError(e, to.StringPtr("InvalidPassword"))
			}

			if verr.Field == "InviteCode" {
				return helpers.InputError(e, to.StringPtr("InvalidInviteCode"))
			}
		}
		return helpers.InputError(e, nil)
	}

	// Check the extra aliases before anything is claimed (an invite use, a
	// handle), so a bad request costs nothing.
	extraAka, err := plc.ValidateExtraAlsoKnownAs(request.AlsoKnownAs)
	if err != nil {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": err.Error()})
	}
	if request.Did != nil && len(extraAka) > 0 {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "alsoKnownAs applies only to a new did:plc"})
	}

	var signupDid string
	if request.Did != nil {
		signupDid = *request.Did

		token := strings.TrimSpace(strings.Replace(e.Request().Header.Get("authorization"), "Bearer ", "", 1))
		if token == "" {
			return helpers.UnauthorizedError(e, to.StringPtr("must authenticate to use an existing did"))
		}
		authDid, err := s.validateServiceAuth(e.Request().Context(), token, "com.atproto.server.createAccount")

		if err != nil {
			logger.Warn("error validating authorization token", "endpoint", "com.atproto.server.createAccount", "error", err)
			return helpers.UnauthorizedError(e, to.StringPtr("invalid authorization token"))
		}

		if authDid != signupDid {
			return helpers.ForbiddenError(e, to.StringPtr("auth did did not match signup did"))
		}

		// Bringing a DID creates its account here; it never re-creates one.
		// The service token only proves the caller can sign as the DID, and
		// this PDS signs such tokens for its own accounts on request, so
		// letting it through would hand out a fresh session and overwrite the
		// existing repo.
		exists, err := s.accountExists(ctx, signupDid)
		if err != nil {
			logger.Error("error looking up existing account", "endpoint", "com.atproto.server.createAccount", "error", err)
			return helpers.ServerError(e, nil)
		}
		if exists {
			return e.JSON(400, map[string]string{"error": "AlreadyExists", "message": "an account with this did already exists on this server"})
		}
	}

	// An external handle has to resolve to the DID now, not per a cached answer.
	handle, err := s.normalizeAndValidateHandle(context.WithValue(ctx, "skip-cache", true), request.Handle, signupDid, "")
	if err != nil {
		return xrpc.Write(e, err)
	}
	request.Handle = handle

	// One signup at a time for a handle, so that one sent again while the
	// first still runs waits for its outcome, and one sent after it failed
	// can continue it.
	unlock, err := s.signupLocks.lock(ctx, request.Handle)
	if err != nil {
		return helpers.ServerError(e, nil)
	}
	defer unlock()

	// see if the handle is already taken
	_, err = s.getActorByHandle(ctx, request.Handle)
	if err != nil && err != gorm.ErrRecordNotFound {
		logger.Error("error looking up handle in db", "endpoint", "com.atproto.server.createAccount", "error", err)
		return helpers.ServerError(e, nil)
	}
	if err == nil {
		return helpers.InputError(e, to.StringPtr("HandleNotAvailable"))
	}

	if did, err := s.passport.ResolveHandle(e.Request().Context(), request.Handle); err == nil && did != signupDid {
		return helpers.InputError(e, to.StringPtr("HandleNotAvailable"))
	}

	if s.config.RequireInvite && strings.TrimSpace(request.InviteCode) == "" {
		return helpers.InputError(e, to.StringPtr("InvalidInviteCode"))
	}

	if isAgentEmail(request.Email) {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "this email domain is reserved"})
	}

	// see if the email is already taken
	_, err = s.getRepoByEmail(ctx, request.Email)
	if err != nil && err != gorm.ErrRecordNotFound {
		logger.Error("error looking up email in db", "endpoint", "com.atproto.server.createAccount", "error", err)
		return helpers.ServerError(e, nil)
	}
	if err == nil {
		return helpers.InputError(e, to.StringPtr("EmailNotAvailable"))
	}

	var k *atcrypto.K256PrivateKey
	var reservedKey *models.ReservedKey

	if signupDid != "" {
		var err error
		reservedKey, err = s.getReservedKey(ctx, signupDid)
		if err != nil {
			logger.Error("error looking up reserved key", "error", err)
			return helpers.ServerError(e, nil)
		}
		if reservedKey != nil {
			k, err = atcrypto.ParsePrivateK256(reservedKey.PrivateKey)
			if err != nil {
				logger.Error("error parsing reserved key", "error", err)
				return helpers.ServerError(e, nil)
			}
		}
		// With no reservation the account gets a new key, which its DID
		// document can't name yet. That is the usual migration, which updates
		// the document afterwards. But a document that already names this PDS
		// expects the key it names to be held here: anything else, a new key
		// or a reservation someone else made for the DID, would sign commits
		// the document doesn't vouch for.
		here, docKey, err := s.didDocForThisPDS(ctx, signupDid)
		if err != nil {
			logger.Error("error resolving did document", "error", err)
			return helpers.ServerError(e, nil)
		}
		if here && k == nil {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "reserved signing key does not exist"})
		}
		if here && k.PublicKey().DIDKey() != docKey {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "reserved signing key does not match the DID document"})
		}
	}

	// The account uses one up when it is stored; this only spares a signup
	// that can't succeed from publishing a DID.
	inviteCode := ""
	if s.config.RequireInvite {
		inviteCode = request.InviteCode
		var usable int64
		if err := s.db.Client().WithContext(ctx).Model(&models.InviteCode{}).Where("code = ? AND remaining_use_count > 0", inviteCode).Count(&usable).Error; err != nil {
			logger.Error("error looking up invite code", "error", err)
			return helpers.ServerError(e, nil)
		}
		if usable == 0 {
			return helpers.InputError(e, to.StringPtr("InvalidInviteCode"))
		}
	}

	// Every account gets a dedicated #atproto_kem key for space repo MACs. A
	// new DID publishes it in its genesis op. An account bringing its DID uses
	// the key it reserved, if any, and the spaces migration publishes it once
	// the account is activated.
	var kemKey *atcrypto.P256PrivateKey
	var reservedKem *models.ReservedKemKey
	if signupDid != "" {
		if k == nil {
			if k, err = atcrypto.GenerateK256(); err != nil {
				logger.Error("error creating signing key", "error", err)
				return helpers.ServerError(e, nil)
			}
		}
		reserved, err := s.getReservedKemKey(ctx, signupDid)
		if err != nil {
			logger.Error("error looking up reserved kem key", "error", err)
			return helpers.ServerError(e, nil)
		}
		if reserved != nil {
			if kemKey, err = atcrypto.ParsePrivateP256(reserved.PrivateKey); err != nil {
				logger.Error("error parsing reserved kem key", "error", err)
				kemKey = nil
			} else {
				reservedKem = reserved
			}
		}
		if kemKey == nil {
			if kemKey, _, err = newKemKey(); err != nil {
				logger.Error("error creating kem key", "error", err)
				return helpers.ServerError(e, nil)
			}
		}
	} else if request.RecoveryKey != "" {
		if _, err := atcrypto.ParsePublicDIDKey(request.RecoveryKey); err != nil {
			return helpers.InputError(e, to.StringPtr("InvalidRequest"))
		}
	}

	hashed, err := password.Hash(request.Password)
	if errors.Is(err, password.ErrTooLong) {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": fmt.Sprintf("Password too long. Maximum length is %d characters.", password.MaxNewLength)})
	}
	if err != nil {
		logger.Error("error hashing password", "error", err)
		return helpers.ServerError(e, nil)
	}

	verificationCode := fmt.Sprintf("%s-%s", helpers.RandomVarchar(6), helpers.RandomVarchar(6))
	urepo, sess, err := s.signUp(ctx, &signup{
		handle:           request.Handle,
		email:            request.Email,
		passwordHash:     hashed,
		inviteCode:       inviteCode,
		verificationCode: verificationCode,
		recoveryKey:      request.RecoveryKey,
		alsoKnownAs:      extraAka,
		did:              signupDid,
		signingKey:       k,
		kemKey:           kemKey,
		reservedKey:      reservedKey,
		reservedKem:      reservedKem,
	})
	switch {
	case errors.Is(err, errSignupHandleTaken):
		return helpers.InputError(e, to.StringPtr("HandleNotAvailable"))
	case errors.Is(err, errSignupEmailTaken):
		return helpers.InputError(e, to.StringPtr("EmailNotAvailable"))
	case errors.Is(err, errSignupDidTaken):
		return e.JSON(400, map[string]string{"error": "AlreadyExists", "message": "an account with this did already exists on this server"})
	case errors.Is(err, errSignupInviteSpent):
		return helpers.InputError(e, to.StringPtr("InvalidInviteCode"))
	case err != nil:
		logger.Error("error creating account", "error", err)
		return helpers.ServerError(e, nil)
	}

	go func() {
		if err := s.sendEmailVerification(urepo.Email, request.Handle, verificationCode); err != nil {
			logger.Error("error sending email verification email", "error", err)
		}
		if err := s.sendWelcomeMail(urepo.Email, request.Handle); err != nil {
			logger.Error("error sending welcome email", "error", err)
		}
	}()

	return e.JSON(200, ComAtprotoServerCreateAccountResponse{
		AccessJwt:  sess.AccessToken,
		RefreshJwt: sess.RefreshToken,
		Handle:     request.Handle,
		Did:        urepo.Did,
	})
}

// initialSessionVersion is a new account's session_version. Browser cookies,
// legacy tokens and OAuth grants are valid only while their recorded version
// equals the account's. Starting every account at 0 meant that if a DID was
// deleted and created again (migrating back), anything issued to the old
// account at a matching version worked again. Starting from the clock puts a
// recreated account far above any version the old one reached by +1 bumps.
// It fits in the int64 column (BIGINT on Postgres, INTEGER on SQLite) until
// 2262.
func initialSessionVersion() int64 { return time.Now().UnixNano() }

// didDocForThisPDS reports whether did's document names this server as its
// #atproto_pds and, if so, the did:key of its #atproto signing key ("" if it
// has none usable). It reads the document as validateServiceAuth just did.
func (s *Server) didDocForThisPDS(ctx context.Context, did string) (bool, string, error) {
	doc, err := s.passport.FetchDoc(ctx, did)
	if err != nil {
		return false, "", err
	}
	here := false
	for _, service := range doc.Service {
		if service.Id != "#atproto_pds" && service.Id != did+"#atproto_pds" {
			continue
		}
		u, err := url.Parse(service.ServiceEndpoint)
		here = err == nil && (strings.EqualFold(u.Host, s.config.Hostname) || strings.EqualFold(u.Hostname(), s.config.Hostname))
		break
	}
	if !here {
		return false, "", nil
	}
	key, err := identity.AtprotoSigningKey(did, doc.VerificationMethods)
	if err != nil {
		return true, "", nil
	}
	return true, key.DIDKey(), nil
}
