package server

import (
	"context"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/password"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

const createAccountNSID = "com.atproto.server.createAccount"

type ComAtprotoServerCreateAccountRequest struct {
	Email      string          `json:"email"`
	Handle     string          `json:"handle"`
	Did        string          `json:"did"`
	Password   string          `json:"password"`
	InviteCode string          `json:"inviteCode"`
	PlcOp      json.RawMessage `json:"plcOp"`
	// RecoveryKey is an optional did:key that is placed FIRST in the genesis
	// PLC operation's rotationKeys, before the PDS's own rotation key, so its
	// holder outranks the PDS for identity recovery.
	RecoveryKey string `json:"recoveryKey"`
	// AlsoKnownAs are extra https URIs published in the genesis PLC
	// operation after the at:// handle, such as an ident.link declaration
	// that the account is an agent of a principal
	// (https://ident.link/agent-of/<did>). Only for a new did:plc: an
	// account bringing its own DID publishes its own document. The lexicon
	// doesn't have it.
	AlsoKnownAs []string `json:"alsoKnownAs"`
}

type ComAtprotoServerCreateAccountResponse struct {
	AccessJwt  string           `json:"accessJwt"`
	RefreshJwt string           `json:"refreshJwt"`
	Handle     string           `json:"handle"`
	Did        string           `json:"did"`
	DidDoc     *identity.DidDoc `json:"didDoc,omitempty"`
}

// The reference's refusals (createAccount.ts and the helpers it calls).
func errHandleAlreadyTaken(handle string) error {
	return xrpc.ErrInvalidRequest("Handle already taken: " + handle)
}

func errEmailAlreadyTaken(email string) error {
	return xrpc.ErrInvalidRequest("Email already taken: " + email)
}

func errInviteCode(message string) error {
	return xrpc.NewError(http.StatusBadRequest, "InvalidInviteCode", message)
}

// errDidHasAccount is cocoon's own. The reference says the handle is taken,
// or fails.
func errDidHasAccount() error {
	return xrpc.NewError(http.StatusBadRequest, "AlreadyExists", "an account with this did already exists on this server")
}

func (s *Server) handleCreateAccount(e echo.Context) error {
	res, err := s.createAccount(e)
	if err != nil {
		return xrpc.Write(e, plcError(err))
	}
	return e.JSON(http.StatusOK, res)
}

// checkInvite refuses a code that can't be used. The account uses it when it is
// stored; this only spares a signup that can't succeed from publishing a DID.
func (s *Server) checkInvite(ctx context.Context, code string) error {
	var usable int64
	if err := s.db.Client().WithContext(ctx).Model(&models.InviteCode{}).Where(usableInvite, code).Count(&usable).Error; err != nil {
		return fmt.Errorf("looking up the invite code: %w", err)
	}
	if usable == 0 {
		return errInviteCode("Provided invite code not available")
	}
	return nil
}

// createAccount checks a signup in the reference's order, so that a request
// with several faults is told of the same one, and creates the account.
func (s *Server) createAccount(e echo.Context) (*ComAtprotoServerCreateAccountResponse, error) {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "createAccount")

	token, err := optionalServiceToken(e)
	if err != nil {
		return nil, err
	}
	requester := ""
	if token != "" {
		if requester, err = s.validateServiceAuth(ctx, token, createAccountNSID); err != nil {
			logger.Warn("refused a service token", "error", err)
			return nil, err
		}
	}

	var request ComAtprotoServerCreateAccountRequest
	if err := xrpc.Bind(e, createAccountNSID, &request); err != nil {
		return nil, err
	}
	if len(request.PlcOp) > 0 {
		return nil, xrpc.ErrInvalidRequest(`Unsupported input: "plcOp"`)
	}
	extraAka, err := plc.ValidateExtraAlsoKnownAs(request.AlsoKnownAs)
	if err != nil {
		return nil, xrpc.ErrInvalidRequest(err.Error())
	}
	if request.Did != "" && len(extraAka) > 0 {
		return nil, xrpc.ErrInvalidRequest("alsoKnownAs applies only to a new did:plc")
	}
	if password.Length(request.Password) > password.MaxNewLength {
		return nil, xrpc.ErrInvalidRequest(fmt.Sprintf("Password too long. Maximum length is %d characters.", password.MaxNewLength))
	}
	if s.config.RequireInvite && request.InviteCode == "" {
		return nil, errInviteCode("No invite code provided")
	}
	if request.Email == "" {
		return nil, xrpc.ErrInvalidRequest("Email is required")
	}
	if !supportedEmail(request.Email) {
		return nil, errEmailUnsupported
	}
	if isAgentEmail(request.Email) {
		return nil, xrpc.ErrInvalidRequest("this email domain is reserved")
	}
	email := normalizeEmail(request.Email)

	// The answer to someone who can't sign as the DID waits for the checks
	// below, as in the reference, except that nobody unknown gets this server
	// to look up a handle elsewhere.
	errMissingAuth := xrpc.NewError(http.StatusUnauthorized, "", "Missing auth to create account with did: "+request.Did)
	authorized := request.Did == "" || request.Did == requester
	if !authorized && !s.isServiceSubdomain(strings.ToLower(request.Handle)) {
		return nil, errMissingAuth
	}
	// An external handle has to resolve to the DID now, not per a cached answer.
	handle, err := s.normalizeAndValidateHandle(context.WithValue(ctx, "skip-cache", true), request.Handle, request.Did, "")
	if err != nil {
		return nil, err
	}

	if s.config.RequireInvite {
		if err := s.checkInvite(ctx, request.InviteCode); err != nil {
			return nil, err
		}
	}

	// One signup at a time for a handle, so that one sent again while the
	// first still runs waits for its outcome, and one sent after it failed
	// can continue it.
	unlock, err := s.handleLocks.lock(ctx, handle)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if request.Did != "" && authorized {
		// Bringing a DID creates its account here; it never re-creates one.
		// The service token only proves the caller can sign as the DID, and
		// this PDS signs such tokens for its own accounts on request, so
		// letting it through would hand out a fresh session and overwrite the
		// existing repo.
		if exists, err := s.accountExists(ctx, request.Did); err != nil {
			return nil, fmt.Errorf("looking up the account of %s: %w", request.Did, err)
		} else if exists {
			return nil, errDidHasAccount()
		}
		// The DID may have had an account here, whose deletion isn't finished.
		// Another one can't begin until the new account is stored: it would
		// take the new one's rows for old ones.
		unlockRepo, err := s.lockReturningDid(ctx, request.Did)
		if err != nil {
			return nil, err
		}
		defer unlockRepo()
	}
	if _, err := s.getActorByHandle(ctx, handle); err == nil {
		return nil, errHandleAlreadyTaken(handle)
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("looking up the handle: %w", err)
	}
	if _, err := s.getRepoByEmail(ctx, email); err == nil {
		return nil, errEmailAlreadyTaken(request.Email)
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("looking up the email address: %w", err)
	}
	if !authorized {
		return nil, errMissingAuth
	}
	// A free handle can still name someone in DNS.
	if did, err := s.passport.ResolveHandle(ctx, handle); err == nil && did != request.Did {
		return nil, errHandleAlreadyTaken(handle)
	}

	in := &signup{
		handle:           handle,
		email:            email,
		inviteCode:       request.InviteCode,
		verificationCode: newEmailCode(),
		recoveryKey:      request.RecoveryKey,
		alsoKnownAs:      extraAka,
		did:              request.Did,
	}
	if in.did != "" {
		if err := s.useReservedKeys(ctx, in); err != nil {
			return nil, err
		}
	} else if in.recoveryKey != "" {
		if _, err := atcrypto.ParsePublicDIDKey(in.recoveryKey); err != nil {
			message := "Unsupported key type " + in.recoveryKey
			if !strings.HasPrefix(in.recoveryKey, "did:key:") {
				message += ": Error: Incorrect prefix for did:key: " + in.recoveryKey
			}
			return nil, xrpc.ErrInvalidRequest(message)
		}
	}
	// A code that isn't required is used all the same. The reference finds out
	// last whether it can be, when it stores the account.
	if !s.config.RequireInvite && request.InviteCode != "" {
		if err := s.checkInvite(ctx, request.InviteCode); err != nil {
			return nil, err
		}
	}
	pw := request.Password
	if pw == "" {
		// The password is optional. Without one nothing signs in until it is
		// reset by email, so what is stored must match no password.
		pw = crand.Text()
	}
	if in.passwordHash, err = s.passwords.Hash(ctx, clientAddressKey(e.RealIP()), pw); err != nil {
		return nil, fmt.Errorf("hashing the password: %w", err)
	}

	urepo, sess, err := s.signUp(ctx, in)
	switch {
	case errors.Is(err, errSignupHandleTaken):
		return nil, errHandleAlreadyTaken(handle)
	case errors.Is(err, errSignupEmailTaken):
		return nil, errEmailAlreadyTaken(request.Email)
	case errors.Is(err, errSignupDidTaken):
		return nil, errDidHasAccount()
	case errors.Is(err, errSignupInviteSpent):
		return nil, errInviteCode("Provided invite code not available")
	case err != nil:
		return nil, fmt.Errorf("creating the account: %w", err)
	}

	go func() {
		if err := s.sendEmailVerification(urepo.Email, handle, in.verificationCode); err != nil {
			logger.Error("error sending email verification email", "error", err)
		}
		if err := s.sendWelcomeMail(urepo.Email, handle); err != nil {
			logger.Error("error sending welcome email", "error", err)
		}
	}()

	return &ComAtprotoServerCreateAccountResponse{
		AccessJwt:  sess.AccessToken,
		RefreshJwt: sess.RefreshToken,
		Handle:     handle,
		Did:        urepo.Did,
		DidDoc:     s.didDocForSignup(ctx, urepo.Did),
	}, nil
}

// didDocForSignup fetches a new account's DID document afresh. It returns nil
// if that fails: the account exists all the same, and its client can look the
// document up itself.
func (s *Server) didDocForSignup(ctx context.Context, did string) *identity.DidDoc {
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, "skip-cache", true), 3*time.Second)
	defer cancel()
	doc, err := s.passport.FetchDoc(ctx, did)
	if err != nil {
		s.logger.Warn("no did document for a new account", "did", did, "error", err)
		return nil
	}
	return doc
}

// useReservedKeys sets the keys of an account that brings its DID: those
// reserved for the DID, or new ones.
func (s *Server) useReservedKeys(ctx context.Context, in *signup) error {
	reserved, err := s.getReservedKey(ctx, in.did)
	if err != nil {
		return fmt.Errorf("looking up the reserved key: %w", err)
	}
	if reserved != nil {
		if in.signingKey, err = atcrypto.ParsePrivateK256(reserved.PrivateKey); err != nil {
			return fmt.Errorf("parsing the reserved key: %w", err)
		}
		in.reservedKey = reserved
	}
	// With no reservation the account gets a new key, which its DID document
	// can't name yet. That is the usual migration, which updates the document
	// afterwards. But a document that already names this PDS expects the key
	// it names to be held here: anything else, a new key or a reservation
	// someone else made for the DID, would sign commits the document doesn't
	// vouch for.
	here, docKey, err := s.didDocForThisPDS(ctx, in.did)
	if err != nil {
		return fmt.Errorf("resolving the did document: %w", err)
	}
	if here && in.signingKey == nil {
		return xrpc.ErrInvalidRequest("reserved signing key does not exist")
	}
	if here && in.signingKey.PublicKey().DIDKey() != docKey {
		return xrpc.ErrInvalidRequest("reserved signing key does not match the DID document")
	}
	if in.signingKey == nil {
		if in.signingKey, err = atcrypto.GenerateK256(); err != nil {
			return fmt.Errorf("generating the signing key: %w", err)
		}
	}

	// Every account gets a dedicated #atproto_kem key for space repo MACs. A
	// new DID publishes it in its genesis op. An account bringing its DID uses
	// the key it reserved, if any, and the spaces migration publishes it once
	// the account is activated.
	reservedKem, err := s.getReservedKemKey(ctx, in.did)
	if err != nil {
		return fmt.Errorf("looking up the reserved kem key: %w", err)
	}
	if reservedKem != nil {
		if in.kemKey, err = atcrypto.ParsePrivateP256(reservedKem.PrivateKey); err == nil {
			in.reservedKem = reservedKem
			return nil
		}
		s.logger.Error("error parsing reserved kem key", "did", in.did, "error", err)
	}
	if in.kemKey, _, err = newKemKey(); err != nil {
		return fmt.Errorf("generating the kem key: %w", err)
	}
	return nil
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

// returnWait is how long createAccount waits for what the DID's last account left to be
// removed. That can take far longer than any client waits. A variable, so that tests can
// make it short.
var returnWait = 30 * time.Second

var errOldAccountLeft = xrpc.NewError(http.StatusServiceUnavailable, "ServiceUnavailable",
	"This account's old data on this server is still being removed. Try again in a few minutes.")

// lockReturningDid takes the lock of a DID that comes to this server, once nothing is left
// of an account that it had here. If that takes too long, whatever is still left is
// removed as before, by the deletion that is going on or by accountDeletionRoutine.
func (s *Server) lockReturningDid(ctx context.Context, did string) (unlock func(), err error) {
	waitCtx, cancel := context.WithTimeout(ctx, returnWait)
	defer cancel()
	unlock, err = s.waitForRepoWrite(waitCtx, did)
	if err == nil {
		if err = s.finishAccountDeletion(waitCtx, did); err == nil {
			return unlock, nil
		}
		unlock()
	}
	if waitCtx.Err() != nil && ctx.Err() == nil {
		return nil, errOldAccountLeft
	}
	return nil, fmt.Errorf("finishing the deletion of %s's last account: %w", did, err)
}
