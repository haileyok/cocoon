package server

import (
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/space"
	"github.com/labstack/echo/v4"
)

// spaceReadMiddleware authenticates a space read, as the reference's
// authorizationOrSpaceCredential does. A space credential and the admin password
// are verified by spaceAuthFromRequest, in the handler; anything else goes
// through the account session middlewares.
func (s *Server) spaceReadMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	session := s.handleLegacySessionMiddleware(s.handleOauthSessionMiddleware(next))
	return func(e echo.Context) error {
		scheme, _, err := parseAuthorization(e.Request())
		if err != nil {
			return xrpc.Write(e, err)
		}
		if scheme == space.CredentialScheme || scheme == schemeBasic {
			return next(e)
		}
		return session(e)
	}
}

// spaceAuthFromRequest returns the caller of a space read: a verified space
// credential, the admin, or an account session.
func (s *Server) spaceAuthFromRequest(e echo.Context) (*spaceAuth, error) {
	scheme, _, err := parseAuthorization(e.Request())
	if err != nil {
		return nil, err
	}
	switch scheme {
	case space.CredentialScheme:
		cred, err := s.verifySpaceCredentialRequest(e)
		if err != nil {
			return nil, err
		}
		return &spaceAuth{credential: cred}, nil
	case schemeBasic:
		setAuthHeaders(e)
		if !s.isAdminBasicAuth(e) {
			return nil, errAuthRequired("AuthenticationRequired", "Authentication Required")
		}
		return &spaceAuth{admin: true}, nil
	}
	return accountAuth(e)
}
