package server

import (
	"net/http"
	"slices"

	"github.com/labstack/echo-contrib/session"
	"github.com/labstack/echo/v4"
)

// handleAccountSignout signs an account out of the browser: the one that the
// form names, as its button does, whichever is active by now. It is a
// same-origin POST, like switching accounts: as a GET, any page could sign the
// user out with a link or an image.
func (s *Server) handleAccountSignout(e echo.Context) error {
	if !s.isSameOriginRequest(e) {
		return e.JSON(http.StatusForbidden, map[string]string{"error": "Forbidden"})
	}

	sess, err := session.Get(s.config.SessionCookieKey, e)
	if err != nil {
		return err
	}

	// If it isn't there, it was signed out already.
	if did := e.FormValue("did"); slices.Contains(getSessionDids(sess), did) {
		removeSessionDid(sess, did)

		maxAge := int(AccountSessionMaxAge.Seconds())
		if len(getSessionDids(sess)) == 0 {
			maxAge = -1
		}

		s.applyAccountSessionOptions(sess, maxAge)

		if err := sess.Save(e.Request(), e.Response()); err != nil {
			return err
		}
	}

	return e.Redirect(303, signinPath(oauthReturnQuery(e.QueryParams().Encode())))
}
