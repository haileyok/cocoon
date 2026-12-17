package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/password"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"golang.org/x/net/html"
	"gorm.io/gorm"
)

// The com.atproto.admin methods about one account. An operator can use them on
// an account that is deactivated or taken down.

// adminAccountView is com.atproto.admin.defs#accountView.
type adminAccountView struct {
	Did              string            `json:"did"`
	Handle           string            `json:"handle"`
	Email            string            `json:"email,omitempty"`
	IndexedAt        string            `json:"indexedAt"`
	EmailConfirmedAt string            `json:"emailConfirmedAt,omitempty"`
	InvitedBy        *inviteCodeView   `json:"invitedBy,omitempty"`
	Invites          *[]inviteCodeView `json:"invites,omitempty"`
	InvitesDisabled  bool              `json:"invitesDisabled"`
	DeactivatedAt    string            `json:"deactivatedAt,omitempty"`
}

func (s *Server) handleAdminGetAccountInfo(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.admin.getAccountInfo")
	if err != nil {
		return xrpc.Write(e, err)
	}
	views, err := s.adminAccountViews(e.Request().Context(), []string{params.String("did")})
	if err != nil {
		return xrpc.InternalError(e, err)
	}
	if len(views) == 0 {
		return xrpc.Fail(e, http.StatusBadRequest, "NotFound", "Account not found")
	}
	return e.JSON(http.StatusOK, views[0])
}

func (s *Server) handleAdminGetAccountInfos(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.admin.getAccountInfos")
	if err != nil {
		return xrpc.Write(e, err)
	}
	views, err := s.adminAccountViews(e.Request().Context(), params.Strings("dids"))
	if err != nil {
		return xrpc.InternalError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"infos": views})
}

// adminAccountViews returns those of dids that have an account here. Their
// invite codes are included where an account needs one, as in the reference.
func (s *Server) adminAccountViews(ctx context.Context, dids []string) ([]adminAccountView, error) {
	conn := s.db.Client().WithContext(ctx)
	views := []adminAccountView{}
	for chunk := range slices.Chunk(dids, 500) {
		var accts []models.RepoActor
		if err := conn.Raw("SELECT r.*, a.* FROM repos r LEFT JOIN actors a ON r.did = a.did WHERE r.did IN ? ORDER BY r.did", chunk).Scan(&accts).Error; err != nil {
			return nil, fmt.Errorf("looking up accounts: %w", err)
		}
		invites, invitedBy := map[string][]inviteCodeView{}, map[string]*inviteCodeView{}
		if s.config.RequireInvite {
			codes, err := s.inviteCodeViews(ctx, func(q *gorm.DB) *gorm.DB {
				return q.Where("for_account IN ? OR code IN (?)", chunk, conn.Model(&models.InviteCodeUse{}).Select("code").Where("used_by IN ?", chunk)).
					Order("created_at, code")
			})
			if err != nil {
				return nil, err
			}
			for _, code := range codes {
				invites[code.ForAccount] = append(invites[code.ForAccount], code)
				for _, use := range code.Uses {
					invitedBy[use.UsedBy] = &code
				}
			}
		}
		for _, acct := range accts {
			view := adminAccountView{
				Did: acct.Repo.Did, Handle: acct.Handle, Email: acct.Email, IndexedAt: httpclient.FormatISO8601(acct.CreatedAt),
				InvitedBy: invitedBy[acct.Repo.Did], InvitesDisabled: acct.InvitesDisabled,
			}
			if view.Handle == "" {
				view.Handle = "handle.invalid"
			}
			if acct.EmailConfirmedAt != nil {
				view.EmailConfirmedAt = httpclient.FormatISO8601(*acct.EmailConfirmedAt)
			}
			if acct.Deactivated && acct.DeactivatedAt != nil {
				view.DeactivatedAt = httpclient.FormatISO8601(*acct.DeactivatedAt)
			}
			if s.config.RequireInvite {
				own := invites[acct.Repo.Did]
				if own == nil {
					own = []inviteCodeView{}
				}
				view.Invites = &own
			}
			views = append(views, view)
		}
	}
	return views, nil
}

func (s *Server) handleAdminDeleteAccount(e echo.Context) error {
	var req struct {
		Did string `json:"did"`
	}
	if err := xrpc.Bind(e, "com.atproto.admin.deleteAccount", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if err := s.deleteAccount(e.Request().Context(), req.Did, nil); err != nil {
		return xrpc.Write(e, err)
	}
	return e.NoContent(http.StatusOK)
}

func (s *Server) handleAdminUpdateAccountHandle(e echo.Context) error {
	var req struct {
		Did    string `json:"did"`
		Handle string `json:"handle"`
	}
	if err := xrpc.Bind(e, "com.atproto.admin.updateAccountHandle", &req); err != nil {
		return xrpc.Write(e, err)
	}
	ctx := e.Request().Context()
	acct, err := s.getRepoActorByDid(ctx, req.Did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return xrpc.InvalidRequest(e, "Account not found")
	}
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("looking up the account: %w", err))
	}
	if err := s.updateHandle(ctx, acct, req.Handle, true); err != nil {
		return xrpc.Write(e, plcError(err))
	}
	return e.NoContent(http.StatusOK)
}

func (s *Server) handleAdminUpdateAccountPassword(e echo.Context) error {
	var req struct {
		Did      string `json:"did"`
		Password string `json:"password"`
	}
	if err := xrpc.Bind(e, "com.atproto.admin.updateAccountPassword", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if req.Password == "" || password.Length(req.Password) > password.MaxNewLength {
		return xrpc.Write(e, errPasswordLength)
	}
	hash, err := password.Hash(req.Password)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("hashing the password: %w", err))
	}
	err = s.db.ResetPassword(e.Request().Context(), req.Did, hash, nil)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		// The reference says nothing of this.
		s.logger.Warn("updateAccountPassword for an account that isn't here", "did", req.Did)
		return e.NoContent(http.StatusOK)
	}
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("storing the password: %w", err))
	}
	return e.NoContent(http.StatusOK)
}

func (s *Server) handleAdminUpdateAccountEmail(e echo.Context) error {
	var req struct {
		Account string `json:"account"` // a DID or a handle
		Email   string `json:"email"`
	}
	if err := xrpc.Bind(e, "com.atproto.admin.updateAccountEmail", &req); err != nil {
		return xrpc.Write(e, err)
	}
	ctx := e.Request().Context()
	column := "a.handle"
	if strings.HasPrefix(req.Account, "did:") {
		column = "r.did"
	} else {
		req.Account = strings.ToLower(req.Account)
	}
	var did string
	if err := s.db.Raw(ctx, "SELECT r.did FROM repos r LEFT JOIN actors a ON r.did = a.did WHERE "+column+" = ?", nil, req.Account).Scan(&did).Error; err != nil {
		return xrpc.InternalError(e, fmt.Errorf("looking up the account: %w", err))
	}
	if did == "" {
		return xrpc.InvalidRequest(e, "Account does not exist: "+req.Account)
	}
	// Unlike the account itself, an operator can give it a disposable address
	// and, as in the reference, anything else that fits.
	email := normalizeEmail(req.Email)
	if email == "" || len(email) > maxEmailBytes || isAgentEmail(email) {
		return xrpc.Write(e, errEmailUnsupported)
	}
	updates := newEmailUpdates(email)
	updates["two_factor_type"] = gorm.Expr("CASE WHEN two_factor_type = ? THEN ? ELSE two_factor_type END", models.TwoFactorTypeEmail, models.TwoFactorTypeNone)
	err := s.db.Client().WithContext(ctx).Model(&models.Repo{}).Where("did = ?", did).Updates(updates).Error
	if isUniqueViolation(err) {
		return xrpc.Write(e, errEmailInUse)
	}
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("storing the address: %w", err))
	}
	return e.NoContent(http.StatusOK)
}

func (s *Server) handleAdminSendEmail(e echo.Context) error {
	req := struct {
		RecipientDid string `json:"recipientDid"`
		Content      string `json:"content"` // HTML
		Subject      string `json:"subject"`
	}{Subject: "Message via your PDS"}
	if err := xrpc.Bind(e, "com.atproto.admin.sendEmail", &req); err != nil {
		return xrpc.Write(e, err)
	}
	acct, err := s.getRepoActorByDid(e.Request().Context(), req.RecipientDid)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return xrpc.InvalidRequest(e, "Recipient not found")
	}
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("looking up the recipient: %w", err))
	}
	if acct.Email == "" || isAgentEmail(acct.Email) {
		return xrpc.Write(e, errNoEmailAddress)
	}
	if err := s.sendOperatorMail(acct.Email, req.Subject, req.Content); err != nil {
		return xrpc.InternalError(e, fmt.Errorf("mailing the message: %w", err))
	}
	// The reference says true even if it has no mail server.
	return e.JSON(http.StatusOK, map[string]bool{"sent": s.mail != nil})
}

// sendOperatorMail mails an operator's HTML message, with its text.
func (s *Server) sendOperatorMail(email, subject, content string) error {
	if s.mail == nil {
		return nil
	}
	s.mailLk.Lock()
	defer s.mailLk.Unlock()

	s.mail.To(email)
	s.mail.Subject(subject)
	s.mail.Plain().Set(htmlText(content))
	s.mail.HTML().Set(content)
	defer s.mail.HTML().Set("") // every other mail is plain
	return s.sendMail(email)
}

// htmlText is what an HTML message says, for a mail client that shows none.
func htmlText(content string) string {
	var out strings.Builder
	z := html.NewTokenizer(strings.NewReader(content))
	hidden := 0
	for {
		switch z.Next() {
		case html.ErrorToken:
			return strings.TrimSpace(out.String())
		case html.TextToken:
			if hidden == 0 {
				out.WriteString(strings.NewReplacer("\r\n", " ", "\n", " ").Replace(string(z.Text())))
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			switch string(name) {
			case "br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6":
				out.WriteString("\n")
			case "style", "script", "title":
				hidden++
			case "a":
				for hasAttr {
					var key, value []byte
					key, value, hasAttr = z.TagAttr()
					if string(key) == "href" {
						out.WriteString("<" + string(value) + "> ")
					}
				}
			}
		case html.EndTagToken:
			switch name, _ := z.TagName(); string(name) {
			case "p", "h1", "h2", "h3", "h4", "h5", "h6":
				out.WriteString("\n")
			case "style", "script", "title":
				hidden = max(hidden-1, 0)
			}
		}
	}
}

// handleTempCheckSignupQueue answers for a server without a signup queue.
func (s *Server) handleTempCheckSignupQueue(e echo.Context) error {
	if e.Get("credentialKind") != credentialLegacyAccess {
		return xrpc.Write(e, errNoOAuth)
	}
	return e.JSON(http.StatusOK, map[string]bool{"activated": true})
}
