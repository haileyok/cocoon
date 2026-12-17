package server

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// adminInviteOwner owns the codes made for nobody in particular, and creates
// all but the ones an account makes for itself.
const adminInviteOwner = "admin"

// usableInvite matches an invite code that can be used: one with uses left
// that nobody disabled, and whose owner isn't taken down.
const usableInvite = `code = ? AND remaining_use_count > 0 AND NOT disabled AND NOT EXISTS (
	SELECT 1 FROM repos WHERE repos.did = invite_codes.did AND repos.takedown_ref IS NOT NULL)`

// newInviteCode makes up an invite code in the reference's form, the
// hostname and eight random bytes: pds-example-com-xxxxx-xxxxx.
func (s *Server) newInviteCode() string {
	return strings.ReplaceAll(s.config.Hostname, ".", "-") + "-" + strings.ToLower(newEmailCode())
}

// storeInviteCodes makes count new codes for each account, or none if count is
// negative.
func (s *Server) storeInviteCodes(ctx context.Context, accounts []string, count, uses int) ([]ComAtprotoServerCreateInviteCodesItem, error) {
	now := httpclient.FormatISO8601(time.Now())
	count = max(count, 0)
	items := make([]ComAtprotoServerCreateInviteCodesItem, 0, len(accounts))
	var rows []models.InviteCode
	for _, account := range accounts {
		item := ComAtprotoServerCreateInviteCodesItem{Account: account, Codes: make([]string, 0, count)}
		for range count {
			code := s.newInviteCode()
			item.Codes = append(item.Codes, code)
			rows = append(rows, models.InviteCode{Code: code, Did: account, RemainingUseCount: uses, CreatedBy: adminInviteOwner, CreatedAt: now})
		}
		items = append(items, item)
	}
	if len(rows) == 0 {
		return items, nil
	}
	if err := s.db.Client().WithContext(ctx).CreateInBatches(rows, 100).Error; err != nil {
		return nil, fmt.Errorf("storing the invite codes: %w", err)
	}
	return items, nil
}

// consumeInviteCode atomically claims one use of an invite code for did. It
// returns false when the code can't be used. The conditional update guarantees
// a single-use code can be consumed at most once, even under concurrent
// createAccount requests, and never drives the count below zero.
func consumeInviteCode(ctx context.Context, tx *db.DB, code, did string) (bool, error) {
	res := tx.Exec(ctx, "UPDATE invite_codes SET remaining_use_count = remaining_use_count - 1 WHERE "+usableInvite, nil, code)
	if res.Error != nil || res.RowsAffected == 0 {
		return false, res.Error
	}
	return true, tx.Create(ctx, &models.InviteCodeUse{Code: code, UsedBy: did, UsedAt: httpclient.FormatISO8601(time.Now())}, nil).Error
}

// inviteCodeView is com.atproto.server.defs#inviteCode. Available is how many
// uses the code had to begin with, as in the reference.
type inviteCodeView struct {
	Code       string              `json:"code"`
	Available  int                 `json:"available"`
	Disabled   bool                `json:"disabled"`
	ForAccount string              `json:"forAccount"`
	CreatedBy  string              `json:"createdBy"`
	CreatedAt  string              `json:"createdAt"`
	Uses       []inviteCodeUseView `json:"uses" gorm:"-"`
}

type inviteCodeUseView struct {
	UsedBy string `json:"usedBy"`
	UsedAt string `json:"usedAt"`
}

// inviteCodeViews returns the invite codes that a query narrows down and
// orders. The query can use the columns of inviteCodeView in snake case, and
// used, the number of uses. A use from before uses were recorded is in
// neither available nor uses.
func (s *Server) inviteCodeViews(ctx context.Context, narrow func(*gorm.DB) *gorm.DB) ([]inviteCodeView, error) {
	conn := s.db.Client().WithContext(ctx)
	used := "(SELECT COUNT(*) FROM invite_code_uses u WHERE u.code = c.code)"
	views := []inviteCodeView{}
	if err := narrow(conn.Table("(?) AS codes", conn.Table("invite_codes c").Select(
		"c.code, c.remaining_use_count + "+used+" AS available, c.disabled, c.did AS for_account, c.created_by, c.created_at, "+used+" AS used",
	))).Scan(&views).Error; err != nil {
		return nil, fmt.Errorf("listing invite codes: %w", err)
	}
	at := make(map[string]int, len(views))
	codes := make([]string, len(views))
	for i := range views {
		views[i].Uses = []inviteCodeUseView{}
		at[views[i].Code], codes[i] = i, views[i].Code
	}
	for chunk := range slices.Chunk(codes, 500) {
		var uses []models.InviteCodeUse
		if err := conn.Where("code IN ?", chunk).Order("used_at DESC").Find(&uses).Error; err != nil {
			return nil, fmt.Errorf("listing the uses of invite codes: %w", err)
		}
		for _, use := range uses {
			v := &views[at[use.Code]]
			v.Uses = append(v.Uses, inviteCodeUseView{UsedBy: use.UsedBy, UsedAt: use.UsedAt})
		}
	}
	return views, nil
}

func (s *Server) handleAdminGetInviteCodes(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.admin.getInviteCodes")
	if err != nil {
		return xrpc.Write(e, err)
	}
	codes, err := s.listInviteCodes(e.Request().Context(), params.String("sort"), params.String("cursor"), int(params.Int("limit")))
	if err != nil {
		return xrpc.Write(e, err)
	}
	out := map[string]any{"codes": codes}
	if n := len(codes); n > 0 {
		last, primary := codes[n-1], int64(0)
		if params.String("sort") == "usage" {
			primary = int64(len(last.Uses))
		} else if t, err := time.Parse(time.RFC3339, last.CreatedAt); err == nil {
			primary = t.UnixMilli()
		}
		out["cursor"] = fmt.Sprintf("%d::%s", primary, last.Code)
	}
	return e.JSON(http.StatusOK, out)
}

// listInviteCodes returns a page of all invite codes: the newest or the most
// used first.
func (s *Server) listInviteCodes(ctx context.Context, sort, cursor string, limit int) ([]inviteCodeView, error) {
	column, ok := map[string]string{"recent": "created_at", "usage": "used"}[sort]
	if !ok {
		return nil, xrpc.ErrInvalidRequest("unknown sort method: " + sort)
	}
	var after any
	var code string
	if cursor != "" {
		parts := strings.Split(cursor, "::")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return nil, errMalformedCursor
		}
		n, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			return nil, errMalformedCursor.Wrap(err)
		}
		after, code = n, parts[1]
		if sort == "recent" {
			after = httpclient.FormatISO8601(time.UnixMilli(n))
		}
	}
	return s.inviteCodeViews(ctx, func(q *gorm.DB) *gorm.DB {
		if cursor != "" {
			q = q.Where(column+" < ? OR ("+column+" = ? AND code < ?)", after, after, code)
		}
		return q.Order(column + " DESC, code DESC").Limit(limit)
	})
}

var errNoOAuth = xrpc.NewError(http.StatusForbidden, "", "OAuth credentials are not supported for this endpoint")

var errMalformedCursor = xrpc.ErrInvalidRequest("Malformed cursor")

func (s *Server) handleAdminDisableInviteCodes(e echo.Context) error {
	var req struct {
		Codes    []string `json:"codes"`
		Accounts []string `json:"accounts"`
	}
	if err := xrpc.Bind(e, "com.atproto.admin.disableInviteCodes", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if slices.Contains(req.Accounts, adminInviteOwner) {
		return xrpc.InvalidRequest(e, "cannot disable admin invite codes")
	}
	for column, values := range map[string][]string{"code": req.Codes, "did": req.Accounts} {
		for chunk := range slices.Chunk(values, 500) {
			if err := s.db.Client().WithContext(e.Request().Context()).Model(&models.InviteCode{}).
				Where(column+" IN ?", chunk).Update("disabled", true).Error; err != nil {
				return xrpc.InternalError(e, fmt.Errorf("disabling invite codes: %w", err))
			}
		}
	}
	return e.NoContent(http.StatusOK)
}

func (s *Server) handleAdminDisableAccountInvites(e echo.Context) error {
	return s.setAccountInvitesDisabled(e, "com.atproto.admin.disableAccountInvites", true)
}

func (s *Server) handleAdminEnableAccountInvites(e echo.Context) error {
	return s.setAccountInvitesDisabled(e, "com.atproto.admin.enableAccountInvites", false)
}

// setAccountInvitesDisabled records whether an account may have invite codes
// of its own making. As in the reference, the codes it has stay usable, and an
// account that isn't here is no error.
func (s *Server) setAccountInvitesDisabled(e echo.Context, nsid string, disabled bool) error {
	var req struct {
		Account string `json:"account"`
	}
	if err := xrpc.Bind(e, nsid, &req); err != nil {
		return xrpc.Write(e, err)
	}
	if err := s.db.Exec(e.Request().Context(), "UPDATE repos SET invites_disabled = ? WHERE did = ?", nil, disabled, req.Account).Error; err != nil {
		return xrpc.InternalError(e, fmt.Errorf("storing whether invites are disabled: %w", err))
	}
	return e.NoContent(http.StatusOK)
}

// handleServerGetAccountInviteCodes lists the account's own codes. Cocoon has
// no setting for codes that accounts make for themselves, so createAvailable
// makes none, as in a reference PDS without PDS_INVITE_INTERVAL.
func (s *Server) handleServerGetAccountInviteCodes(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.server.getAccountInviteCodes")
	if err != nil {
		return xrpc.Write(e, err)
	}
	acct := e.Get("repo").(*models.RepoActor)
	if e.Get("credentialKind") != credentialLegacyAccess {
		return xrpc.Write(e, errNoOAuth)
	}
	if !acct.Active() {
		return xrpc.Fail(e, http.StatusBadRequest, "NotFound", "Account not found")
	}
	codes, err := s.inviteCodeViews(e.Request().Context(), func(q *gorm.DB) *gorm.DB {
		q = q.Where("for_account = ? AND NOT disabled", acct.Repo.Did)
		if !params.Bool("includeUsed") {
			q = q.Where("used < available")
		}
		return q.Order("created_at, code")
	})
	if err != nil {
		return xrpc.InternalError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"codes": codes})
}
