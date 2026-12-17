package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/gt"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// com.atproto.admin.defs#repoRef and the status fields of
// com.atproto.admin.updateSubjectStatus / getSubjectStatus. Only repo subjects
// are supported; record and blob subjects return an error.

type AdminRepoRef struct {
	Type string `json:"$type" validate:"required,atproto-nsid"`
	Did  string `json:"did" validate:"required,atproto-did"`
}

type AdminRecordRef struct {
	Type string `json:"$type" validate:"required,atproto-nsid"`
	Uri  string `json:"uri" validate:"required"`
}

type AdminBlobRef struct {
	Type string `json:"$type" validate:"required,atproto-nsid"`
	Did  string `json:"did" validate:"required,atproto-did"`
	Cid  string `json:"cid" validate:"required"`
}

type AdminStatusAttr struct {
	Applied *bool   `json:"applied" validate:"required"`
	Ref     *string `json:"ref,omitempty"`
}

type AdminUpdateSubjectStatusRequest struct {
	Subject     any              `json:"subject" validate:"required"`
	Takedown    *AdminStatusAttr `json:"takedown,omitempty"`
	Deactivated *AdminStatusAttr `json:"deactivated,omitempty"`
}

func (s *Server) handleAdminUpdateSubjectStatus(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleAdminUpdateSubjectStatus")

	var req AdminUpdateSubjectStatusRequest
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding", "error", err)
		return helpers.ServerError(e, nil)
	}

	did, err := adminRepoSubjectDid(req.Subject)
	if err != nil {
		if isSpaceRecordSubject(req.Subject) {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Space records cannot be taken down"})
		}
		return helpers.InputError(e, to.StringPtr("UnsupportedSubject"))
	}

	if (req.Takedown != nil && req.Takedown.Applied == nil) || (req.Deactivated != nil && req.Deactivated.Applied == nil) {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "applied is required"})
	}

	// As in the reference PDS, one request can't both take an account down and
	// reactivate it.
	if req.Takedown != nil && *req.Takedown.Applied && req.Deactivated != nil && !*req.Deactivated.Applied {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Cannot activate and takedown an account at the same time"})
	}

	// An unknown subject is a client error, as in getSubjectStatus; the
	// status updates below would change no row and then fail to announce it.
	if _, err := s.getRepoActorByDid(ctx, did); errors.Is(err, gorm.ErrRecordNotFound) {
		return helpers.InputError(e, to.StringPtr("SubjectNotFound"))
	} else if err != nil {
		logger.Error("error loading repo", "did", did, "error", err)
		return helpers.ServerError(e, nil)
	}

	if req.Takedown != nil {
		if err := s.setRepoTakedown(ctx, did, *req.Takedown.Applied, req.Takedown.Ref); err != nil {
			logger.Error("error applying takedown", "did", did, "error", err)
			return helpers.ServerError(e, nil)
		}
	}

	if req.Deactivated != nil {
		if err := s.setRepoDeactivated(ctx, did, *req.Deactivated.Applied); err != nil {
			logger.Error("error applying deactivation", "did", did, "error", err)
			return helpers.ServerError(e, nil)
		}
	}

	urepo, err := s.getRepoActorByDid(ctx, did)
	if err != nil {
		logger.Error("error loading repo", "did", did, "error", err)
		return helpers.ServerError(e, nil)
	}

	takedown := adminTakedownStatus(urepo.Repo.TakedownRef)
	return e.JSON(200, map[string]any{
		"subject":     AdminRepoRef{Type: "com.atproto.admin.defs#repoRef", Did: did},
		"takedown":    takedown,
		"deactivated": &AdminStatusAttr{Applied: to.BoolPtr(urepo.Repo.Deactivated)},
	})
}

func (s *Server) handleAdminGetSubjectStatus(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleAdminGetSubjectStatus")

	did := e.QueryParam("did")
	if did == "" {
		uri := e.QueryParam("uri")
		if strings.HasPrefix(uri, space.SpaceURIPrefix) {
			return s.spaceRecordSubjectStatus(e, uri)
		}
		if uri != "" {
			return helpers.InputError(e, to.StringPtr("UnsupportedSubject"))
		}
		return helpers.InputError(e, to.StringPtr("InvalidRequest"))
	}
	if _, err := atmos.ParseDID(did); err != nil {
		return helpers.InputError(e, to.StringPtr("InvalidRequest"))
	}

	urepo, err := s.getRepoActorByDid(ctx, did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return helpers.InputError(e, to.StringPtr("SubjectNotFound"))
	}
	if err != nil {
		logger.Error("error loading repo", "did", did, "error", err)
		return helpers.ServerError(e, nil)
	}

	return e.JSON(200, map[string]any{
		"subject":     AdminRepoRef{Type: "com.atproto.admin.defs#repoRef", Did: did},
		"takedown":    adminTakedownStatus(urepo.Repo.TakedownRef),
		"deactivated": &AdminStatusAttr{Applied: to.BoolPtr(urepo.Repo.Deactivated)},
	})
}

// adminRepoSubjectDid returns the DID of a #repoRef subject. Record and blob
// subjects are not supported and return an error.
func adminRepoSubjectDid(subject any) (string, error) {
	switch sv := subject.(type) {
	case AdminRepoRef:
		if sv.Type != "" && sv.Type != "com.atproto.admin.defs#repoRef" {
			return "", fmt.Errorf("unsupported subject type %q", sv.Type)
		}
		if _, err := atmos.ParseDID(sv.Did); err != nil {
			return "", err
		}
		return sv.Did, nil
	case map[string]any:
		// echo binds unknown JSON objects as map[string]any
		typ, _ := sv["$type"].(string)
		did, _ := sv["did"].(string)
		if typ == "com.atproto.admin.defs#repoRef" {
			if _, err := atmos.ParseDID(did); err != nil {
				return "", err
			}
			return did, nil
		}
		return "", fmt.Errorf("unsupported subject type %q", typ)
	default:
		return "", fmt.Errorf("unsupported subject")
	}
}

// isSpaceRecordSubject reports whether a subject is a strongRef to a space
// record. Space records have no takedown of their own: taking down the
// account covers them.
func isSpaceRecordSubject(subject any) bool {
	sv, ok := subject.(map[string]any)
	if !ok {
		return false
	}
	uri, _ := sv["uri"].(string)
	return strings.HasPrefix(uri, space.SpaceURIPrefix)
}

// spaceRecordSubjectStatus reports a space record as never taken down.
func (s *Server) spaceRecordSubjectStatus(e echo.Context, uri string) error {
	var rec models.SpaceRecord
	if err := s.db.Raw(e.Request().Context(), "SELECT * FROM space_records WHERE uri = ? LIMIT 1", nil, uri).Scan(&rec).Error; err != nil {
		return helpers.ServerError(e, nil)
	}
	if rec.Uri == "" {
		return helpers.InputError(e, to.StringPtr("SubjectNotFound"))
	}
	return e.JSON(200, map[string]any{
		"subject":  map[string]string{"$type": "com.atproto.repo.strongRef", "uri": rec.Uri, "cid": rec.Cid},
		"takedown": &AdminStatusAttr{Applied: to.BoolPtr(false)},
	})
}

func adminTakedownStatus(ref *string) *AdminStatusAttr {
	if ref == nil {
		return &AdminStatusAttr{Applied: to.BoolPtr(false)}
	}
	return &AdminStatusAttr{Applied: to.BoolPtr(true), Ref: ref}
}

// setRepoTakedown applies or clears a takedown: applied sets takedown_ref to
// ref (or a placeholder), clearing sets it to NULL.
func (s *Server) setRepoTakedown(ctx context.Context, did string, applied bool, ref *string) error {
	unlock := s.lockRepoWrite(did)
	defer unlock()

	if applied {
		r := "admin"
		if ref != nil && *ref != "" {
			r = *ref
		}
		// Like the reference PDS's takedownAccount, a takedown also ends every
		// session in the same transaction: legacy, OAuth, and pending OAuth
		// authorizations. Bumping session_version invalidates browser cookies.
		err := s.db.Transaction(ctx, func(tx *db.DB) error {
			if err := tx.Exec(ctx, "UPDATE repos SET takedown_ref = ?, session_version = session_version + 1 WHERE did = ?", nil, r, did).Error; err != nil {
				return err
			}
			for _, query := range []string{
				"DELETE FROM tokens WHERE did = ?",
				"DELETE FROM refresh_tokens WHERE did = ?",
				"DELETE FROM oauth_tokens WHERE sub = ?",
				"DELETE FROM oauth_authorization_requests WHERE sub = ?",
			} {
				if err := tx.Exec(ctx, query, nil, did).Error; err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	} else {
		if err := s.db.Exec(ctx, "UPDATE repos SET takedown_ref = NULL WHERE did = ?", nil, did).Error; err != nil {
			return err
		}
	}

	// Announce the resulting status either way, so relays and AppViews stop
	// (or resume) serving the account.
	return s.emitAccountStatus(ctx, did)
}

// emitAccountStatus sends an #account event with the account's stored
// status. Reading it back, rather than deriving it from the change just made,
// keeps a takedown reported while deactivation is toggled underneath it.
func (s *Server) emitAccountStatus(ctx context.Context, did string) error {
	var repo models.Repo
	if err := s.db.First(ctx, &repo, "did = ?", did).Error; err != nil {
		return err
	}
	s.evtman.AddEvent(context.TODO(), &firehose.Event{
		RepoAccount: &comatproto.SyncSubscribeRepos_Account{
			Active: repo.Active(),
			DID:    did,
			Status: optString(repo.Status()),
			Seq:    time.Now().UnixMicro(),
			Time:   httpclient.FormatISO8601(time.Now()),
		},
	})
	return nil
}

// setRepoDeactivated applies or clears account deactivation, matching what
// com.atproto.server.deactivateAccount (and activateAccount) do, and emits the
// matching firehose events.
func (s *Server) setRepoDeactivated(ctx context.Context, did string, applied bool) error {
	unlock := s.lockRepoWrite(did)
	defer unlock()

	if err := s.db.Exec(ctx, "UPDATE repos SET deactivated = ? WHERE did = ?", nil, applied, did).Error; err != nil {
		return err
	}

	if err := s.emitAccountStatus(ctx, did); err != nil || applied {
		return err
	}
	urepo, err := s.getRepoActorByDid(ctx, did)
	if err != nil {
		return err
	}
	if urepo.Active() {
		s.announceHandleAndHead(ctx, urepo)
	}
	return nil
}

// optString converts a nullable string to an atmos option.
func optString(p *string) gt.Option[string] {
	if p == nil {
		return gt.None[string]()
	}
	return gt.Some(*p)
}
