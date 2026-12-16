package server

import (
	"fmt"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/google/uuid"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoServerCreateInviteCodesRequest struct {
	CodeCount   *int      `json:"codeCount,omitempty"`
	UseCount    int       `json:"useCount" validate:"required"`
	ForAccounts *[]string `json:"forAccounts,omitempty"`
}

type ComAtprotoServerCreateInviteCodesResponse []ComAtprotoServerCreateInviteCodesItem

type ComAtprotoServerCreateInviteCodesItem struct {
	Account string   `json:"account"`
	Codes   []string `json:"codes"`
}

// maxInviteCodesPerRequest caps the codes one createInviteCodes call makes,
// across all of its accounts. The lexicon sets no bound, but codeCount sizes
// an allocation and a run of inserts, so an unchecked one can exhaust memory
// and take the whole server down.
const maxInviteCodesPerRequest = 1000

// validateInviteCodesRequest returns why a createInviteCodes request is
// refused, or "" when it is acceptable.
func validateInviteCodesRequest(codeCount, useCount, accounts int) string {
	switch {
	case codeCount < 1 || codeCount > maxInviteCodesPerRequest:
		return fmt.Sprintf("codeCount must be between 1 and %d", maxInviteCodesPerRequest)
	case useCount < 1:
		return "useCount must be at least 1"
	case accounts < 1 || accounts > maxInviteCodesPerRequest:
		return fmt.Sprintf("forAccounts must hold between 1 and %d accounts", maxInviteCodesPerRequest)
	case codeCount*accounts > maxInviteCodesPerRequest:
		// Both factors are at most maxInviteCodesPerRequest, so this cannot overflow.
		return fmt.Sprintf("codeCount times the number of forAccounts must be at most %d", maxInviteCodesPerRequest)
	}
	return ""
}

func (s *Server) handleCreateInviteCodes(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleServerCreateInviteCodes")

	var req ComAtprotoServerCreateInviteCodesRequest
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := e.Validate(req); err != nil {
		logger.Error("error validating", "error", err)
		return helpers.InputError(e, nil)
	}

	if req.CodeCount == nil {
		req.CodeCount = to.IntPtr(1)
	}

	if req.ForAccounts == nil {
		req.ForAccounts = to.StringSlicePtr([]string{"admin"})
	}

	if msg := validateInviteCodesRequest(*req.CodeCount, req.UseCount, len(*req.ForAccounts)); msg != "" {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": msg})
	}

	codes := make([]ComAtprotoServerCreateInviteCodesItem, 0, len(*req.ForAccounts))

	for _, did := range *req.ForAccounts {
		ics := make([]string, 0, *req.CodeCount)

		for range *req.CodeCount {
			ic := uuid.NewString()
			ics = append(ics, ic)

			if err := s.db.Create(ctx, &models.InviteCode{
				Code:              ic,
				Did:               did,
				RemainingUseCount: req.UseCount,
			}, nil).Error; err != nil {
				logger.Error("error creating invite code", "error", err)
				return helpers.ServerError(e, nil)
			}
		}

		codes = append(codes, ComAtprotoServerCreateInviteCodesItem{
			Account: did,
			Codes:   ics,
		})
	}

	return e.JSON(200, codes)
}
