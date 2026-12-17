package server

import (
	"fmt"
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

type ComAtprotoServerCreateInviteCodesRequest struct {
	CodeCount   int       `json:"codeCount"`
	UseCount    int       `json:"useCount"`
	ForAccounts *[]string `json:"forAccounts,omitempty"`
}

type ComAtprotoServerCreateInviteCodesResponse struct {
	Codes []ComAtprotoServerCreateInviteCodesItem `json:"codes"`
}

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
// refused, or "" when it is acceptable. As in the reference, numbers below one
// make no codes, or codes that can't be used.
func validateInviteCodesRequest(codeCount, accounts int) string {
	switch {
	case codeCount > maxInviteCodesPerRequest:
		return fmt.Sprintf("codeCount must be at most %d", maxInviteCodesPerRequest)
	case accounts > maxInviteCodesPerRequest:
		return fmt.Sprintf("forAccounts must hold at most %d accounts", maxInviteCodesPerRequest)
	case codeCount*accounts > maxInviteCodesPerRequest:
		// Both factors are at most maxInviteCodesPerRequest, so this cannot overflow.
		return fmt.Sprintf("codeCount times the number of forAccounts must be at most %d", maxInviteCodesPerRequest)
	}
	return ""
}

func (s *Server) handleCreateInviteCodes(e echo.Context) error {
	var req ComAtprotoServerCreateInviteCodesRequest
	if err := xrpc.Bind(e, "com.atproto.server.createInviteCodes", &req); err != nil {
		return xrpc.Write(e, err)
	}

	accounts := []string{adminInviteOwner}
	if req.ForAccounts != nil {
		accounts = *req.ForAccounts
	}
	if msg := validateInviteCodesRequest(req.CodeCount, len(accounts)); msg != "" {
		return xrpc.InvalidRequest(e, msg)
	}
	codes, err := s.storeInviteCodes(e.Request().Context(), accounts, req.CodeCount, req.UseCount)
	if err != nil {
		return xrpc.InternalError(e, err)
	}
	return e.JSON(http.StatusOK, ComAtprotoServerCreateInviteCodesResponse{Codes: codes})
}
