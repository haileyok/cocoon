package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/password"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
)

type ComAtprotoServerCreateSessionRequest struct {
	Identifier      string  `json:"identifier"`
	Password        string  `json:"password"`
	AuthFactorToken *string `json:"authFactorToken,omitempty"`
	AllowTakendown  bool    `json:"allowTakendown,omitempty"`
}

type ComAtprotoServerCreateSessionResponse struct {
	AccessJwt       string  `json:"accessJwt"`
	RefreshJwt      string  `json:"refreshJwt"`
	Handle          string  `json:"handle"`
	Did             string  `json:"did"`
	Email           string  `json:"email"`
	EmailConfirmed  bool    `json:"emailConfirmed"`
	EmailAuthFactor bool    `json:"emailAuthFactor"`
	Active          bool    `json:"active"`
	Status          *string `json:"status,omitempty"`
}

func (s *Server) handleCreateSession(e echo.Context) error {
	ctx := e.Request().Context()

	var req ComAtprotoServerCreateSessionRequest
	if err := xrpc.Bind(e, "com.atproto.server.createSession", &req); err != nil {
		return xrpc.Write(e, err)
	}

	// No account has a longer identifier, so don't count one against the
	// limits (or look it up).
	if len(req.Identifier) > maxLoginIdentifierBytes {
		return wrongCredentials(e)
	}

	if !s.loginLimits.allow(e, req.Identifier, s.limitNow()) {
		return rateLimitExceeded(e)
	}

	if password.Length(req.Password) > password.MaxLength {
		return xrpc.Fail(e, http.StatusUnauthorized, "AuthenticationRequired", "Password too long. Consider resetting your password.")
	}

	req.Identifier = strings.ToLower(req.Identifier)
	var idtype string
	if _, err := atmos.ParseDID(req.Identifier); err == nil {
		idtype = "did"
	} else if _, err := atmos.ParseHandle(req.Identifier); err == nil {
		idtype = "handle"
	} else {
		idtype = "email"
	}

	var repo models.RepoActor
	var err error
	switch idtype {
	case "did":
		err = s.db.Raw(ctx, "SELECT r.*, a.* FROM repos r LEFT JOIN actors a ON r.did = a.did WHERE r.did = ?", nil, req.Identifier).Scan(&repo).Error
	case "handle":
		err = s.db.Raw(ctx, "SELECT r.*, a.* FROM actors a LEFT JOIN repos r ON a.did = r.did WHERE a.handle = ?", nil, req.Identifier).Scan(&repo).Error
	case "email":
		err = s.db.Raw(ctx, "SELECT r.*, a.* FROM repos r LEFT JOIN actors a ON r.did = a.did WHERE r.email = ?", nil, req.Identifier).Scan(&repo).Error
	}

	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("looking up repo: %w", err))
	}

	// Compare a password for an account that doesn't exist too, so that the
	// time it takes doesn't tell.
	if repo.Repo.Did == "" {
		repo.Password = unknownAccountHash
	}
	// What looks like an app password nearly always is one, so it is compared
	// with those first, which saves the other comparison. If somebody's own
	// password is one of their app passwords, too, the session is the app's,
	// which may do less.
	client := clientAddressKey(e.RealIP())
	var app *models.AppPassword
	if isAppPasswordShaped(req.Password) {
		if app, err = s.findAppPassword(ctx, client, repo.Repo.Did, req.Password); err != nil {
			return xrpc.InternalError(e, fmt.Errorf("looking up app password: %w", err))
		}
		// As in the reference PDS, it doesn't open a taken-down account, not
		// even for a restricted session.
		if repo.Repo.TakenDown() {
			app = nil
		}
	}
	if app == nil {
		right, err := s.passwords.Matches(ctx, client, repo.Password, req.Password)
		if err != nil {
			return xrpc.InternalError(e, fmt.Errorf("comparing the password: %w", err))
		}
		if !right || repo.Repo.Did == "" {
			return wrongCredentials(e)
		}
	}

	hasSecondFactor, err := s.hasSecondFactor(ctx, &repo.Repo)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("checking second factor: %w", err))
	}

	// The Bluesky app shows its "check your email" code box for any
	// AuthFactorTokenRequired, so authenticator codes, YubiKey OTPs, and
	// backup codes all arrive through authFactorToken.
	token := ""
	if req.AuthFactorToken != nil {
		token = *req.AuthFactorToken
	}
	// An app password needs no code. It is for apps that can't ask for one, and
	// only a session that has been past this check can make one. The reference
	// PDS checks a code that is sent all the same. Here it is refused, right or
	// wrong: checking it would let an app lock the account's owner out with
	// wrong ones, or replace the code in their mail.
	res := secondFactorOK
	if token != "" && (app != nil || !hasSecondFactor) {
		res = secondFactorInvalid
	} else if app == nil {
		res, err = s.checkSecondFactor(ctx, &repo, token)
	}
	if errors.Is(err, errYubiCloudUnavailable) {
		return xrpc.Fail(e, http.StatusServiceUnavailable, "YubiKeyCheckUnavailable",
			"Couldn't check your YubiKey with Yubico right now. Try again shortly, or use another sign-in method.")
	}
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("checking second factor: %w", err))
	}
	if res != secondFactorOK {
		prompt := "Enter the code from your authenticator app or security key, or a backup code"
		if res == secondFactorRequired {
			creds, err := s.getTwoFactorCredentials(ctx, repo.Repo.Did)
			if err != nil {
				return xrpc.InternalError(e, fmt.Errorf("checking second factor: %w", err))
			}
			if len(creds) == 0 {
				prompt = "A sign in code has been sent to your email address"
			}
		}
		return secondFactorXrpcError(e, res, prompt)
	}

	// As in the reference PDS, a taken-down account gets no session unless the
	// client asks for the restricted one, which can only request a
	// createAccount service token to migrate away.
	scope := accessScope
	if repo.Repo.TakenDown() {
		if !req.AllowTakendown {
			return accountTakedownError(e)
		}
		scope = takendownScope
	}

	if app != nil {
		scope = app.Scope()
	}

	sess, err := s.beginSession(ctx, s.db, &repo.Repo, scope, app)
	if errors.Is(err, errAppPasswordRevoked) {
		return wrongCredentials(e)
	}
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("creating session: %w", err))
	}
	if scope != takendownScope { // whose refresh token isn't stored
		s.rememberTokens(sess)
	}

	return e.JSON(200, ComAtprotoServerCreateSessionResponse{
		AccessJwt:       sess.AccessToken,
		RefreshJwt:      sess.RefreshToken,
		Handle:          repo.Handle,
		Did:             repo.Repo.Did,
		Email:           repo.Email,
		EmailConfirmed:  repo.EmailConfirmedAt != nil,
		EmailAuthFactor: hasSecondFactor,
		Active:          repo.Active(),
		Status:          repo.Status(),
	})
}

// unknownAccountHash is the hash of a random password nobody has kept.
const unknownAccountHash = "$2a$10$pv9sg7aftxy1xG60abwUSOKQEfYivz1q3vQTKfxUybF9oBZXtjqoK"

// wrongCredentials is the one answer to a sign-in that names no account and to
// one with the wrong password.
func wrongCredentials(e echo.Context) error {
	return xrpc.Fail(e, http.StatusUnauthorized, "AuthenticationRequired", "Invalid identifier or password")
}

// accountTakedownError is the reference PDS's AuthRequiredError for a
// taken-down account.
func accountTakedownError(e echo.Context) error {
	return xrpc.Fail(e, http.StatusUnauthorized, "AccountTakedown", "Account has been taken down")
}

func (s *Server) clearTwoFactorCode(ctx context.Context, did string) error {
	return s.db.Exec(ctx, "UPDATE repos SET two_factor_code = NULL, two_factor_code_expires_at = NULL WHERE did = ?", nil, did).Error
}

func (s *Server) createAndSendTwoFactorCode(ctx context.Context, repo models.RepoActor) error {
	// TODO: when implementing a new type of 2FA there should be some logic in here to send the
	// right type of code

	code := fmt.Sprintf("%s-%s", helpers.RandomVarchar(5), helpers.RandomVarchar(5))
	eat := time.Now().Add(10 * time.Minute).UTC()

	if err := s.db.Exec(ctx, "UPDATE repos SET two_factor_code = ?, two_factor_code_expires_at = ? WHERE did = ?", nil, code, eat, repo.Repo.Did).Error; err != nil {
		return fmt.Errorf("updating repo: %w", err)
	}

	if err := s.sendTwoFactorCode(repo.Email, repo.Handle, code); err != nil {
		return fmt.Errorf("sending email: %w", err)
	}

	return nil
}
