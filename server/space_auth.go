package server

import (
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/space"
	"github.com/labstack/echo/v4"
)

// spaceReadMiddleware authenticates a space read: a request presenting a
// space credential (Authorization: Atproto-Space-Credential ...) is verified by the
// handler, anything else goes through the account session middlewares.
func (s *Server) spaceReadMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	session := s.handleLegacySessionMiddleware(s.handleOauthSessionMiddleware(next))
	return func(e echo.Context) error {
		scheme, _, err := parseAuthorization(e.Request())
		if err != nil {
			return xrpc.Write(e, err)
		}
		if scheme == space.CredentialScheme {
			return next(e)
		}
		return session(e)
	}
}

func isSpaceCredentialRequest(e echo.Context) bool {
	scheme, _, _ := parseAuthorization(e.Request())
	return scheme == space.CredentialScheme
}

// spaceAuthFromRequest returns the caller of a space read: a verified space
// credential, or an account session.
func (s *Server) spaceAuthFromRequest(e echo.Context) (*spaceAuth, error) {
	if isSpaceCredentialRequest(e) {
		cred, err := s.verifySpaceCredentialRequest(e)
		if err != nil {
			return nil, err
		}
		return &spaceAuth{credential: cred}, nil
	}
	return accountAuth(e)
}
