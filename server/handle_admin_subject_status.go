package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/space"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/gt"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// adminStatus is com.atproto.admin.defs#statusAttr.
type adminStatus struct {
	Applied bool    `json:"applied"`
	Ref     *string `json:"ref,omitempty"`
}

func adminTakedownStatus(ref *string) adminStatus { return adminStatus{Applied: ref != nil, Ref: ref} }

const (
	adminRepoRef  = "com.atproto.admin.defs#repoRef"
	adminBlobRef  = "com.atproto.admin.defs#repoBlobRef"
	repoStrongRef = "com.atproto.repo.strongRef"
)

func (s *Server) handleAdminUpdateSubjectStatus(e echo.Context) error {
	var req struct {
		Subject     map[string]any `json:"subject"`
		Takedown    *adminStatus   `json:"takedown"`
		Deactivated *adminStatus   `json:"deactivated"`
	}
	if err := xrpc.Bind(e, "com.atproto.admin.updateSubjectStatus", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if req.Takedown != nil && req.Takedown.Applied && req.Deactivated != nil && !req.Deactivated.Applied {
		return xrpc.InvalidRequest(e, "Cannot activate and takedown an account at the same time")
	}
	if err := s.updateSubjectStatus(e.Request().Context(), req.Subject, req.Takedown, req.Deactivated); err != nil {
		return xrpc.Write(e, err)
	}
	res := map[string]any{"subject": req.Subject}
	if req.Takedown != nil {
		res["takedown"] = req.Takedown
	}
	return e.JSON(http.StatusOK, res)
}

// updateSubjectStatus changes nothing, and reports no error, for an account,
// record or blob that isn't here, as in the reference.
func (s *Server) updateSubjectStatus(ctx context.Context, subject map[string]any, takedown, deactivated *adminStatus) error {
	typ, _ := subject["$type"].(string)
	did, _ := subject["did"].(string)
	if typ != adminRepoRef {
		switch {
		case takedown == nil:
			return nil // only an account can be deactivated
		case typ == repoStrongRef:
			uri, _ := subject["uri"].(string)
			if strings.HasPrefix(uri, space.SpaceURIPrefix) {
				return xrpc.ErrInvalidRequest("Space records cannot be taken down")
			}
			did, path, err := parseRecordURI(uri)
			if err != nil {
				return err
			}
			return s.setRecordTakedown(ctx, did, path, *takedown)
		case typ == adminBlobRef:
			cid, _ := subject["cid"].(string)
			c, err := cidutil.ParseKey(cid)
			if err != nil {
				return xrpc.ErrInvalidRequest("Invalid CID")
			}
			return s.setBlobTakedown(ctx, did, c, *takedown)
		}
		return xrpc.ErrInvalidRequest("Invalid subject (" + typ + ")")
	}

	if takedown != nil {
		err := s.setRepoTakedown(ctx, did, takedown.Applied, takedown.Ref)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("changing the takedown of %s: %w", did, err)
		}
	}
	if deactivated != nil {
		err := s.setRepoDeactivated(ctx, did, deactivated.Applied)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return xrpc.ErrInvalidRequest("Account not found")
		}
		if err != nil {
			return fmt.Errorf("changing the deactivation of %s: %w", did, err)
		}
	}
	if takedown == nil && deactivated == nil {
		unlock := s.lockRepoWrite(did)
		defer unlock()
		// As the reference does: the status is announced again.
		err := s.setAccountStatus(ctx, did, false, func(*db.DB) error { return nil })
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("announcing the status of %s: %w", did, err)
		}
	}
	return nil
}

func (s *Server) handleAdminGetSubjectStatus(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.admin.getSubjectStatus")
	if err != nil {
		return xrpc.Write(e, err)
	}
	status, err := s.subjectStatus(e.Request().Context(), params.String("did"), params.String("uri"), params.String("blob"))
	if err != nil {
		return xrpc.Write(e, err)
	}
	if status == nil {
		return xrpc.Fail(e, http.StatusBadRequest, "NotFound", "Subject not found")
	}
	return e.JSON(http.StatusOK, status)
}

// subjectStatus is getSubjectStatus's answer, or nil for a subject that isn't
// here.
func (s *Server) subjectStatus(ctx context.Context, did, uri, blob string) (map[string]any, error) {
	status := func(subject map[string]string, takedown adminStatus) map[string]any {
		return map[string]any{"subject": subject, "takedown": takedown}
	}
	switch {
	case blob != "":
		if did == "" {
			return nil, xrpc.ErrInvalidRequest("Must provide a did to request blob state")
		}
		c, err := cidutil.ParseKey(blob)
		if err != nil {
			return nil, xrpc.ErrInvalidRequest("Invalid CID")
		}
		if here, err := s.hasBlob(ctx, did, c); err != nil || !here {
			return nil, err
		}
		takedown, err := s.takedownOf(ctx, did, c.String())
		if err != nil {
			return nil, err
		}
		return status(map[string]string{"$type": adminBlobRef, "did": did, "cid": blob}, adminTakedownStatus(takedown)), nil

	case strings.HasPrefix(uri, space.SpaceURIPrefix):
		// Space records have no takedown of their own: taking down the
		// account covers them.
		var rec models.SpaceRecord
		if err := s.db.Raw(ctx, "SELECT * FROM space_records WHERE uri = ? AND did IN (SELECT did FROM repos) LIMIT 1", nil, uri).Scan(&rec).Error; err != nil || rec.Uri == "" {
			return nil, err
		}
		return status(map[string]string{"$type": repoStrongRef, "uri": rec.Uri, "cid": rec.Cid}, adminStatus{}), nil

	case uri != "":
		did, path, err := parseRecordURI(uri)
		if err != nil {
			return nil, err
		}
		cid, err := s.recordCid(ctx, did, path)
		if err != nil || cid == "" {
			return nil, err
		}
		takedown, err := s.takedownOf(ctx, did, path)
		if err != nil {
			return nil, err
		}
		return status(map[string]string{"$type": repoStrongRef, "uri": uri, "cid": cid}, adminTakedownStatus(takedown)), nil

	case did != "":
		var repo models.Repo
		if err := s.db.Raw(ctx, "SELECT did, takedown_ref, deactivated FROM repos WHERE did = ?", nil, did).Scan(&repo).Error; err != nil || repo.Did == "" {
			return nil, err
		}
		res := status(map[string]string{"$type": adminRepoRef, "did": did}, adminTakedownStatus(repo.TakedownRef))
		res["deactivated"] = adminStatus{Applied: repo.Deactivated}
		return res, nil
	}
	return nil, xrpc.ErrInvalidRequest("No provided subject")
}

// setRepoTakedown applies or clears a takedown: applied sets takedown_ref to
// ref (or the time), clearing sets it to NULL.
func (s *Server) setRepoTakedown(ctx context.Context, did string, applied bool, ref *string) error {
	unlock := s.lockRepoWrite(did)
	defer unlock()

	if applied {
		r := takedownRef(ref)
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
