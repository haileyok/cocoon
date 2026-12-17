package server

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/gorilla/sessions"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

const (
	sessionDidKey  = "did"
	sessionDidsKey = "dids"

	// The authorization request that the latest sign-in with one was made
	// for, and the account signed in to.
	signinRequestKey    = "signin_request"
	signinRequestDidKey = "signin_request_did"
)

func normalizeSessionDids(dids []string) []string {
	normalized := make([]string, 0, len(dids))
	for _, did := range dids {
		if did == "" || slices.Contains(normalized, did) {
			continue
		}
		normalized = append(normalized, did)
	}
	return normalized
}

func getSessionDids(sess *sessions.Session) []string {
	if sess == nil {
		return nil
	}

	if val, ok := sess.Values[sessionDidsKey]; ok {
		switch dids := val.(type) {
		case []string:
			return normalizeSessionDids(dids)
		case []any:
			out := make([]string, 0, len(dids))
			for _, did := range dids {
				if s, ok := did.(string); ok {
					out = append(out, s)
				}
			}
			return normalizeSessionDids(out)
		}
	}

	if did, ok := sess.Values[sessionDidKey].(string); ok && did != "" {
		return []string{did}
	}

	return nil
}

func setSessionDids(sess *sessions.Session, dids []string) {
	if sess == nil {
		return
	}

	normalized := normalizeSessionDids(dids)
	if len(normalized) == 0 {
		delete(sess.Values, sessionDidKey)
		delete(sess.Values, sessionDidsKey)
		return
	}

	sess.Values[sessionDidsKey] = normalized
	if activeDid, ok := sess.Values[sessionDidKey].(string); !ok || !slices.Contains(normalized, activeDid) {
		sess.Values[sessionDidKey] = normalized[0]
	}
}

func getActiveSessionDid(sess *sessions.Session) string {
	if sess == nil {
		return ""
	}

	dids := getSessionDids(sess)
	if len(dids) == 0 {
		return ""
	}

	if activeDid, ok := sess.Values[sessionDidKey].(string); ok && slices.Contains(dids, activeDid) {
		return activeDid
	}
	return dids[0]
}

func setActiveSessionDid(sess *sessions.Session, did string) bool {
	if sess == nil || did == "" {
		return false
	}

	dids := getSessionDids(sess)
	if !slices.Contains(dids, did) {
		dids = append(dids, did)
	}
	setSessionDids(sess, dids)

	current, _ := sess.Values[sessionDidKey].(string)
	if current == did {
		return false
	}
	sess.Values[sessionDidKey] = did
	return true
}

// recordSigninRequest remembers that the user signed in to did for the
// authorization request in query, if there is one.
func recordSigninRequest(sess *sessions.Session, did, query string) {
	q, err := url.ParseQuery(query)
	if err != nil {
		return
	}
	id, err := oauth.DecodeRequestUri(q.Get("request_uri"))
	if err != nil || len(id) > maxSigninRequestBytes {
		return
	}
	sess.Values[signinRequestKey] = id
	sess.Values[signinRequestDidKey] = did
}

// maxSigninRequestBytes leaves room for any id that PAR returns, and keeps
// one made up by the browser from outgrowing the session's cookie.
const maxSigninRequestBytes = 64

// canContinueAs reports whether the user may answer req as did, an account in
// the session. With prompt=login that takes a sign-in made for this request,
// so one made before it began doesn't count. The reference binds the token it
// gives out at sign-in to the request in the same way.
func canContinueAs(sess *sessions.Session, req *provider.OauthAuthorizationRequest, did string) bool {
	if req.Parameters.Prompt == nil || *req.Parameters.Prompt != "login" {
		return true
	}
	return sess.Values[signinRequestKey] == req.RequestId && sess.Values[signinRequestDidKey] == did
}

// accountsFor returns the accounts as which the user may answer req.
func accountsFor(sess *sessions.Session, req *provider.OauthAuthorizationRequest, accounts []models.RepoActor) []models.RepoActor {
	var out []models.RepoActor
	for _, a := range accounts {
		if canContinueAs(sess, req, a.Repo.Did) {
			out = append(out, a)
		}
	}
	return out
}

func removeSessionDid(sess *sessions.Session, did string) {
	if sess == nil || did == "" {
		return
	}

	next := make([]string, 0)
	for _, existingDid := range getSessionDids(sess) {
		if existingDid != did {
			next = append(next, existingDid)
		}
	}
	setSessionDids(sess, next)
}

// formIsFor reports whether the page that a form was sent from was shown for
// repo, the account that is active now. Another account may have become active
// since: the user switched in another tab, or the session of the page's account
// ended. A form must not do to that one what its page said about the first.
// Check this after getSessionRepoOrErr, which is what picks another account.
func formIsFor(e echo.Context, repo *models.RepoActor) bool {
	return e.FormValue("did") == repo.Repo.Did
}

// outdatedForm answers a form that isn't for repo, the active account. It sends
// the user to next, a page for that account, and says that nothing was done.
func (s *Server) outdatedForm(e echo.Context, sess *sessions.Session, repo *models.RepoActor, next string) error {
	sess.AddFlash("That page was out of date, so nothing was done. You're using "+repo.Handle+" now.", "error")
	sess.Save(e.Request(), e.Response())
	return e.Redirect(303, next)
}

func (s *Server) getSessionAccountActors(ctx context.Context, sess *sessions.Session) ([]models.RepoActor, bool, error) {
	changed := false
	validDids := make([]string, 0)
	var accounts []models.RepoActor
	for _, did := range getSessionDids(sess) {
		repo, err := s.getRepoActorByDid(ctx, did)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				changed = true
				continue
			}
			return nil, changed, err
		}
		version, _ := sess.Values["version:"+did].(int64)
		// Cookies issued before session versioning belong to version zero.
		if version != repo.SessionVersion {
			changed = true
			continue
		}
		validDids = append(validDids, did)
		accounts = append(accounts, *repo)
	}

	if changed {
		setSessionDids(sess, validDids)
	}
	return accounts, changed, nil
}

func (s *Server) resolveLoginHintToDid(ctx context.Context, loginHint string) (string, error) {
	loginHint = strings.TrimSpace(loginHint)
	if loginHint == "" {
		return "", gorm.ErrRecordNotFound
	}

	if _, err := atmos.ParseDID(loginHint); err == nil {
		return loginHint, nil
	}

	normalizedHandle := strings.ToLower(loginHint)
	if _, err := atmos.ParseHandle(normalizedHandle); err == nil {
		actor, err := s.getActorByHandle(ctx, normalizedHandle)
		if err != nil {
			return "", err
		}
		return actor.Did, nil
	}

	return "", gorm.ErrRecordNotFound
}
