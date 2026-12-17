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
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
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
	if err := s.db.Raw(e.Request().Context(), "SELECT * FROM space_records WHERE uri = ? AND did IN (SELECT did FROM repos) LIMIT 1", nil, uri).Scan(&rec).Error; err != nil {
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
		return s.setAccountStatus(ctx, did, false, func(tx *db.DB) error {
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
	}
	return s.setAccountStatus(ctx, did, false, func(tx *db.DB) error {
		return tx.Exec(ctx, "UPDATE repos SET takedown_ref = NULL WHERE did = ?", nil, did).Error
	})
}

// setAccountStatus runs change, which updates did's status, and stores the
// events announcing the result in the same transaction: a status relays were
// never told of would stay wrong there until the next change. The #account
// event carries the stored status, read back after the change, so a takedown
// is still reported while deactivation is toggled underneath it.
//
// With reactivate, an account that ends up active also has its handle and
// head announced, as the reference's sequenceAccountActivation does. Writes
// made while it was inactive sent no events, so relays need the current head
// to verify the next #commit against. The caller holds the repo write lock.
func (s *Server) setAccountStatus(ctx context.Context, did string, reactivate bool, change func(tx *db.DB) error) error {
	return s.evtpersister.persistEvents(ctx, func(tx *db.DB) ([]*firehose.Event, error) {
		if err := change(tx); err != nil {
			return nil, err
		}
		var repo models.RepoActor
		if err := tx.Raw(ctx, "SELECT r.*, a.* FROM repos r LEFT JOIN actors a ON r.did = a.did WHERE r.did = ?", nil, did).Scan(&repo).Error; err != nil {
			return nil, err
		}
		if repo.Repo.Did == "" {
			return nil, gorm.ErrRecordNotFound
		}
		now := httpclient.FormatISO8601(time.Now())
		events := []*firehose.Event{{
			RepoAccount: &comatproto.SyncSubscribeRepos_Account{Active: repo.Active(), DID: did, Status: optString(repo.Status()), Time: now},
		}}
		if !reactivate || !repo.Active() {
			return events, nil
		}
		events = append(events, &firehose.Event{
			RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: did, Handle: gt.Some(repo.Handle), Time: now},
		})
		if len(repo.Root) == 0 {
			return events, nil
		}
		root, err := cbor.ParseCIDBytes(repo.Root)
		if err != nil {
			return nil, fmt.Errorf("casting repo root for sync event: %w", err)
		}
		commit, err := sqlite_blockstore.NewReadOnly(ctx, did, tx).GetBlock(root)
		if err != nil {
			return nil, fmt.Errorf("reading head for sync event: %w", err)
		}
		blocks, err := syncCar(root, commit)
		if err != nil {
			return nil, err
		}
		return append(events, &firehose.Event{
			RepoSync: &comatproto.SyncSubscribeRepos_Sync{DID: did, Rev: repo.Rev, Blocks: blocks, Time: time.Now().Format(time.RFC3339Nano)},
		}), nil
	})
}

// setRepoDeactivated applies or clears account deactivation, matching what
// com.atproto.server.deactivateAccount and activateAccount do, and emits the
// matching firehose events.
func (s *Server) setRepoDeactivated(ctx context.Context, did string, applied bool) error {
	unlock := s.lockRepoWrite(did)
	defer unlock()
	return s.storeDeactivated(ctx, did, applied)
}

// storeDeactivated is setRepoDeactivated for a caller that holds the repo
// write lock.
func (s *Server) storeDeactivated(ctx context.Context, did string, applied bool) error {
	if applied {
		return s.setAccountStatus(ctx, did, false, func(tx *db.DB) error {
			return tx.Exec(ctx, "UPDATE repos SET deactivated = ?, deactivated_at = ? WHERE did = ?", nil, true, time.Now().UTC(), did).Error
		})
	}
	err := s.setAccountStatus(ctx, did, true, func(tx *db.DB) error {
		if err := tx.Exec(ctx, "UPDATE repos SET deactivated = ?, deactivated_at = NULL WHERE did = ?", nil, false, did).Error; err != nil {
			return err
		}
		return unparkSpacesMigration(ctx, tx, did)
	})
	s.wakeSpacesMigration()
	return err
}

// optString converts a nullable string to an atmos option.
func optString(p *string) gt.Option[string] {
	if p == nil {
		return gt.None[string]()
	}
	return gt.Some(*p)
}
