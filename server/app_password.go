package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// App passwords are the reference PDS's: a password for one app, that its
// session can be told from the account's own, and that can be taken back
// without changing that one. What such a session may not do:
//
//   - change who holds the account, or delete, move or suspend it, and make
//     more app passwords (needsAccountPassword);
//   - read or write direct messages, or create an account elsewhere, unless
//     the app password is privileged (isPrivilegedMethod), whether through the
//     proxy or with a service token;
//   - see the account's personal details among its preferences.

var errAppPasswordRevoked = errors.New("app password has been revoked")

// maxAppPasswordName is more than any client allows and what Postgres can
// index.
const maxAppPasswordName = 1024

// needsAccountPassword reports whether a request is for one of the methods that
// the reference PDS opens only to its full access scope (ACCESS_FULL in
// auth-scope.ts). It goes by the route echo matched, so that no spelling of a
// method's name gets around it.
func needsAccountPassword(e echo.Context) bool {
	method, ok := strings.CutPrefix(e.Path(), "/xrpc/")
	if !ok {
		return false
	}
	return accountPasswordMethods[method] ||
		strings.HasPrefix(method, "com.atproto.space.") || strings.HasPrefix(method, "com.atproto.memberspace.")
}

var accountPasswordMethods = map[string]bool{
	"com.atproto.identity.requestPlcOperationSignature": true,
	"com.atproto.identity.signPlcOperation":             true,
	"com.atproto.repo.importRepo":                       true,
	"com.atproto.server.activateAccount":                true,
	"com.atproto.server.createAppPassword":              true,
	"com.atproto.server.deactivateAccount":              true,
	"com.atproto.server.getAccountInviteCodes":          true,
	"com.atproto.server.requestAccountDelete":           true,
	"com.atproto.server.requestEmailUpdate":             true,
	"com.atproto.server.updateEmail":                    true,
	// Not the reference's. It makes an account that this one controls.
	createAgentNSID: true,
}

type AppPasswordResponse struct {
	Name       string `json:"name"`
	Password   string `json:"password,omitempty"`
	CreatedAt  string `json:"createdAt"`
	Privileged bool   `json:"privileged"`
}

func (s *Server) handleCreateAppPassword(e echo.Context) error {
	ctx := e.Request().Context()
	if e.Get("credentialKind") != credentialLegacyAccess {
		return xrpc.Write(e, errNoOAuth)
	}
	var req struct {
		Name       string `json:"name"`
		Privileged bool   `json:"privileged"`
	}
	if err := xrpc.Bind(e, "com.atproto.server.createAppPassword", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if len(req.Name) > maxAppPasswordName {
		return xrpc.InvalidRequest(e, "name is too long")
	}

	secret := strings.ToLower(helpers.RandomVarchar(16))
	secret = secret[:4] + "-" + secret[4:8] + "-" + secret[8:12] + "-" + secret[12:]
	hash, err := s.passwords.Hash(ctx, clientAddressKey(e.RealIP()), secret)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("hashing app password: %w", err))
	}
	sess := requestSession(e)
	createdAt := time.Now().UTC().Truncate(time.Millisecond)
	// Hashing takes a while. The session may have been ended meanwhile, perhaps
	// because it was a thief's.
	res := s.db.Exec(ctx, `INSERT INTO app_passwords (did, name, password_hash, tag, privileged, created_at)
		SELECT r.did, ?, ?, ?, ?, ? FROM sessions s JOIN repos r ON r.did = s.did AND r.session_version = s.session_version
		WHERE s.id = ? AND s.did = ? ON CONFLICT DO NOTHING`, nil,
		req.Name, hash, appPasswordTag(sess.Did, secret), req.Privileged, createdAt, sess.SessionID, sess.Did)
	if res.Error != nil {
		return xrpc.InternalError(e, fmt.Errorf("storing app password: %w", res.Error))
	}
	if res.RowsAffected == 0 {
		if _, err := s.sessionAccount(ctx, sess); errors.Is(err, errSessionEnded) {
			return s.refuseEndedSession(e, sess)
		} else if err != nil {
			return xrpc.InternalError(e, fmt.Errorf("looking up session: %w", err))
		}
		// The reference PDS answers 500 here.
		return xrpc.InvalidRequest(e, "there is already an app password with this name")
	}
	return e.JSON(http.StatusOK, AppPasswordResponse{
		Name:       req.Name,
		Password:   secret,
		CreatedAt:  httpclient.FormatISO8601(createdAt),
		Privileged: req.Privileged,
	})
}

func (s *Server) handleListAppPasswords(e echo.Context) error {
	if !isPasswordSession(e) {
		return xrpc.Write(e, errNoOAuth)
	}
	var rows []models.AppPassword
	if err := s.db.Raw(e.Request().Context(), "SELECT name, created_at, privileged FROM app_passwords WHERE did = ? ORDER BY created_at DESC, name",
		nil, e.Get("did")).Scan(&rows).Error; err != nil {
		return xrpc.InternalError(e, fmt.Errorf("listing app passwords: %w", err))
	}
	passwords := make([]AppPasswordResponse, 0, len(rows))
	for _, r := range rows {
		passwords = append(passwords, AppPasswordResponse{Name: r.Name, CreatedAt: httpclient.FormatISO8601(r.CreatedAt), Privileged: r.Privileged})
	}
	return e.JSON(http.StatusOK, map[string]any{"passwords": passwords})
}

// handleRevokeAppPassword deletes an app password and ends the sessions begun
// with it. As in the reference PDS, an app may revoke any of them, its own
// too, and revoking one that doesn't exist is no error.
func (s *Server) handleRevokeAppPassword(e echo.Context) error {
	if !isPasswordSession(e) {
		return xrpc.Write(e, errNoOAuth)
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := xrpc.Bind(e, "com.atproto.server.revokeAppPassword", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if err := s.revokeAppPassword(e.Request().Context(), e.Get("did").(string), req.Name); err != nil {
		return xrpc.InternalError(e, fmt.Errorf("revoking app password: %w", err))
	}
	return e.NoContent(http.StatusOK)
}

// revokeAppPassword deletes the app password and all its sessions at once, unless
// they are many: a bot that logs in all the time leaves 100,000. Those go first, a
// few at a time, so that nobody has to wait long for the write lock. If that is cut
// short, the app password is still there to be revoked again.
func (s *Server) revokeAppPassword(ctx context.Context, did, name string) error {
	for {
		err := s.db.Transaction(ctx, func(tx *db.DB) error {
			// First, since beginning a session locks this row on Postgres: the
			// next statements find the sessions that were begun until now, and
			// there will be no more.
			if err := tx.Exec(ctx, "DELETE FROM app_passwords WHERE did = ? AND name = ?", nil, did, name).Error; err != nil {
				return err
			}
			var n int
			if err := tx.Raw(ctx, "SELECT COUNT(*) FROM (SELECT 1 FROM sessions WHERE did = ? AND app_password = ? LIMIT ?) AS some_of_them",
				nil, did, name, sessionPruneBatchSize+1).Scan(&n).Error; err != nil {
				return err
			}
			if n > sessionPruneBatchSize {
				return errManySessions
			}
			// By now it's all of them. A step can end fewer than there are, if
			// others end the same ones.
			_, err := endAppPasswordSessions(ctx, tx, did, name, "DELETE FROM sessions WHERE did = ? AND app_password = ? RETURNING id")
			return err
		})
		if !errors.Is(err, errManySessions) {
			return err
		}
		// Not deleteInSteps: a wait for the disk would leave the app password good for
		// longer.
		if _, err := deleteInStepsWith(ctx, s.db, sessionPruneBatchSize, func() error { return nil }, func(tx *db.DB, n int) (int64, error) {
			return endAppPasswordSessions(ctx, tx, did, name, "DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE did = ? AND app_password = ? LIMIT ?) RETURNING id", n)
		}); err != nil {
			return err
		}
	}
}

var errManySessions = errors.New("too many sessions for one transaction")

// endAppPasswordSessions runs a statement that deletes sessions begun with an app
// password, deletes their refresh tokens, and returns how many sessions that were.
// The sessions go first: a refresh locks its session's row, so once they are gone
// no more refresh tokens can appear.
func endAppPasswordSessions(ctx context.Context, tx *db.DB, did, name, sql string, args ...any) (int64, error) {
	var ids []string
	if err := tx.Raw(ctx, sql, nil, append([]any{did, name}, args...)...).Scan(&ids).Error; err != nil || len(ids) == 0 {
		return 0, err
	}
	return int64(len(ids)), tx.Exec(ctx, "DELETE FROM session_refresh_tokens WHERE did = ? AND session_id IN ?", nil, did, ids).Error
}

// findAppPassword returns the account's app password that secret is, or nil. The
// time it takes doesn't tell whether there are any, or an account: it compares a
// hash in any case. (Anybody can find a secret with a given tag, so the tag alone
// must not make a difference.)
func (s *Server) findAppPassword(ctx context.Context, client, did, secret string) (*models.AppPassword, error) {
	var rows []models.AppPassword
	if err := s.db.Raw(ctx, "SELECT * FROM app_passwords WHERE did = ? AND tag = ?", nil, did, appPasswordTag(did, secret)).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for i := range rows {
		if ok, err := s.passwords.Matches(ctx, client, rows[i].PasswordHash, secret); err != nil {
			return nil, err
		} else if ok {
			return &rows[i], nil
		}
	}
	if len(rows) == 0 {
		// Only for the time it takes. A match must not count: that password
		// would open every account.
		if _, err := s.passwords.Matches(ctx, client, unknownAccountHash, secret); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

// holdAppPassword makes sure, in the transaction that begins a session, that
// its app password hasn't been revoked since it was looked up, nor will be
// before the transaction ends. Revoking it then finds the session.
func holdAppPassword(ctx context.Context, tx *db.DB, app *models.AppPassword) error {
	// This changes nothing: it is how to lock a row on both databases.
	res := tx.Exec(ctx, "UPDATE app_passwords SET name = name WHERE did = ? AND name = ? AND password_hash = ?", nil, app.Did, app.Name, app.PasswordHash)
	if res.Error == nil && res.RowsAffected == 0 {
		return errAppPasswordRevoked
	}
	return res.Error
}

// isAppPasswordShaped reports whether secret could be an app password:
// xxxx-xxxx-xxxx-xxxx in lower-case base32.
func isAppPasswordShaped(secret string) bool {
	if len(secret) != 19 {
		return false
	}
	for i := range len(secret) {
		c := secret[i]
		if i%5 == 4 {
			if c != '-' {
				return false
			}
		} else if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

// appPasswordTag is 16 bits of a hash. Knowing it leaves 64 of an app
// password's 80 random bits to guess, at the slow hash's pace.
func appPasswordTag(did, secret string) int {
	sum := sha256.Sum256([]byte("cocoon app password\x00" + did + "\x00" + secret))
	return int(binary.BigEndian.Uint16(sum[:]))
}
