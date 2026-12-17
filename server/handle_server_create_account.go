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
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	"github.com/jcalabro/atmos"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
	"github.com/jcalabro/gt"
	"github.com/labstack/echo/v4"
	"golang.org/x/crypto/bcrypt"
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
	handle, herr := s.normalizeAndValidateHandle(context.WithValue(ctx, "skip-cache", true), request.Handle, signupDid)
	if herr != nil {
		return herr.respond(e)
	}
	request.Handle = handle

	// see if the handle is already taken
	actor, err := s.getActorByHandle(ctx, request.Handle)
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

	// Choose the signing key before an invite use is claimed, so a refusal
	// here doesn't spend one.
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

	// Claim one invite use atomically before any account creation so that
	// concurrent signups cannot exceed a code's remaining uses. Done after the
	// handle/email availability checks so those failures don't burn a use.
	if s.config.RequireInvite {
		consumed, err := s.consumeInviteCode(ctx, request.InviteCode)
		if err != nil {
			logger.Error("error consuming invite code", "error", err)
			return helpers.ServerError(e, nil)
		}
		if !consumed {
			return helpers.InputError(e, to.StringPtr("InvalidInviteCode"))
		}
	}

	// TODO: unsupported domains

	if k == nil {
		k, err = atcrypto.GenerateK256()
		if err != nil {
			logger.Error("error creating signing key", "endpoint", "com.atproto.server.createAccount", "error", err)
			return helpers.ServerError(e, nil)
		}
	}

	// Every account gets a dedicated #atproto_kem key for space repo MACs. A
	// new DID publishes it in its genesis op. An account bringing its DID uses
	// the key it reserved, if any, and the spaces migration publishes it once
	// the account is activated.
	var kemKey *atcrypto.P256PrivateKey
	var reservedKem *models.ReservedKemKey
	if signupDid != "" {
		reserved, err := s.getReservedKemKey(ctx, signupDid)
		if err != nil {
			logger.Error("error looking up reserved kem key", "error", err)
		}
		if reserved != nil {
			if kemKey, err = atcrypto.ParsePrivateP256(reserved.PrivateKey); err != nil {
				logger.Error("error parsing reserved kem key", "error", err)
				kemKey = nil
			} else {
				reservedKem = reserved
			}
		}
	}
	kemDidKey := ""
	if kemKey == nil {
		if kemKey, kemDidKey, err = newKemKey(); err != nil {
			logger.Error("error creating kem key", "endpoint", "com.atproto.server.createAccount", "error", err)
			return helpers.ServerError(e, nil)
		}
	}

	if signupDid == "" {
		if request.RecoveryKey != "" {
			if _, err := atcrypto.ParsePublicDIDKey(request.RecoveryKey); err != nil {
				return helpers.InputError(e, to.StringPtr("InvalidRequest"))
			}
		}

		did, op, err := s.plcClient.CreateDID(k, kemDidKey, request.RecoveryKey, request.Handle, extraAka...)
		if err != nil {
			logger.Error("error creating operation", "endpoint", "com.atproto.server.createAccount", "error", err)
			return helpers.ServerError(e, nil)
		}

		if err := s.plcClient.SendOperation(e.Request().Context(), did, op); err != nil {
			logger.Error("error sending plc op", "endpoint", "com.atproto.server.createAccount", "error", err)
			return helpers.ServerError(e, nil)
		}
		signupDid = did
	}

	hashed, err := bcrypt.GenerateFromPassword([]byte(request.Password), 10)
	if err != nil {
		logger.Error("error hashing password", "error", err)
		return helpers.ServerError(e, nil)
	}

	verificationExpiry := time.Now().Add(emailVerificationCodeLifetime).UTC()
	urepo := models.Repo{
		Did:                   signupDid,
		CreatedAt:             time.Now(),
		Email:                 request.Email,
		EmailVerificationCode: to.StringPtr(fmt.Sprintf("%s-%s", helpers.RandomVarchar(6), helpers.RandomVarchar(6))),
		// confirmEmail treats a code without an expiry as expired, so the
		// code mailed at signup needs one to be usable at all.
		EmailVerificationCodeExpiresAt: &verificationExpiry,
		Password:                       string(hashed),
		SigningKey:                     k.Bytes(),
		KemKey:                         kemKey.Bytes(),
		Deactivated:                    request.Did != nil,
		SessionVersion:                 initialSessionVersion(),
	}

	actor = &models.Actor{
		Did:    signupDid,
		Handle: request.Handle,
	}

	// The primary keys on repos and actors refuse a concurrent signup for
	// the same DID that slipped past the existence check above.
	if err := s.db.Create(ctx, &urepo, nil).Error; err != nil {
		logger.Error("error inserting new repo", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := s.db.Create(ctx, &actor, nil).Error; err != nil {
		logger.Error("error inserting new actor", "error", err)
		return helpers.ServerError(e, nil)
	}

	root, rev, err := s.initializeGenesisRepo(context.TODO(), urepo.Did, urepo.SigningKey)
	if err != nil {
		logger.Error("error initializing genesis repo", "error", err)
		return helpers.ServerError(e, nil)
	}

	// A brought DID's document doesn't name the KEM key yet.
	if request.Did != nil {
		if err := s.registerSpacesMigration(ctx, urepo.Did, urepo.Deactivated); err != nil {
			logger.Error("error registering spaces migration", "error", err)
			return helpers.ServerError(e, nil)
		}
	}

	if urepo.Active() {
		s.evtman.AddEvent(context.TODO(), &firehose.Event{
			RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{
				DID:    urepo.Did,
				Handle: gt.Some(request.Handle),
				Seq:    time.Now().UnixMicro(), // TODO: no
				Time:   httpclient.FormatISO8601(time.Now()),
			},
		})

		// The reference's sequenceAccountCreation announces the new account
		// as active between its #identity and #sync, so relays learn its
		// hosting status without waiting for a later status change.
		s.evtman.AddEvent(context.TODO(), &firehose.Event{
			RepoAccount: &comatproto.SyncSubscribeRepos_Account{
				Active: true,
				DID:    urepo.Did,
				Time:   httpclient.FormatISO8601(time.Now()),
			},
		})

		if err := s.emitRepoSync(context.TODO(), urepo.Did, rev, root); err != nil {
			logger.Error("error emitting repo sync event", "error", err)
		}
	}

	sess, err := s.createSession(ctx, &urepo)
	if err != nil {
		logger.Error("error creating new session", "error", err)
		return helpers.ServerError(e, nil)
	}

	// A reservation may already be the DID's published key. Remove only the
	// consumed key, and only after an identical durable account copy exists.
	if reservedKey != nil {
		if err := s.db.Exec(ctx, "DELETE FROM reserved_keys WHERE key_did = ? AND EXISTS (SELECT 1 FROM repos WHERE did = ? AND signing_key = ?)", nil, reservedKey.KeyDid, signupDid, reservedKey.PrivateKey).Error; err != nil {
			logger.Error("error deleting consumed reserved key", "error", err)
		}
	}
	// Likewise the KEM reservation, only once the account holds its key, so
	// a failed attempt leaves it for the next.
	if reservedKem != nil {
		if err := s.deleteReservedKemKey(ctx, reservedKem); err != nil {
			logger.Error("error deleting reserved kem key", "error", err)
		}
	}

	go func() {
		if err := s.sendEmailVerification(urepo.Email, actor.Handle, *urepo.EmailVerificationCode); err != nil {
			logger.Error("error sending email verification email", "error", err)
		}
		if err := s.sendWelcomeMail(urepo.Email, actor.Handle); err != nil {
			logger.Error("error sending welcome email", "error", err)
		}
	}()

	return e.JSON(200, ComAtprotoServerCreateAccountResponse{
		AccessJwt:  sess.AccessToken,
		RefreshJwt: sess.RefreshToken,
		Handle:     request.Handle,
		Did:        signupDid,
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

// initializeGenesisRepo commits an empty MST for did and records it as the
// repo's current head.
func (s *Server) initializeGenesisRepo(ctx context.Context, did string, signingKey []byte) (cbor.CID, string, error) {
	bs := s.getBlockstore(ctx, did)

	r := &openedRepo{
		did:   did,
		tree:  mst.NewTree(bs),
		clock: atmos.NewTIDClock(0),
	}

	root, rev, err := commitRepo(bs, r, signingKey)
	if err != nil {
		return cbor.CID{}, "", fmt.Errorf("commit genesis repo: %w", err)
	}

	if err := s.UpdateRepo(ctx, did, root, rev); err != nil {
		return cbor.CID{}, "", fmt.Errorf("update repo after genesis commit: %w", err)
	}

	return root, rev, nil
}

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
