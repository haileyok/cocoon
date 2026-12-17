package server

import (
	"bytes"
	"fmt"
	"io"
	"strconv"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleSyncGetBlob(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleSyncGetBlob")

	did := e.QueryParam("did")
	if did == "" {
		return helpers.InputError(e, nil)
	}

	cstr := e.QueryParam("cid")
	if cstr == "" {
		return helpers.InputError(e, nil)
	}

	// A key, so a well-formed CID cocoon can't store (a CIDv0, say) is looked
	// up and not found, as before.
	c, err := cidutil.ParseKey(cstr)
	if err != nil {
		return helpers.InputError(e, nil)
	}

	urepo, err := s.getRepoActorByDid(ctx, did)
	if err != nil {
		logger.Error("could not find user for requested blob", "error", err)
		return helpers.InputError(e, nil)
	}

	if !urepo.Active() && e.Get("inactiveRepoRead") != urepo.Repo.Did {
		return helpers.InputError(e, to.StringPtr("RepoDeactivated"))
	}

	// Use the same public references as listBlobs. An upload alone isn't public.
	var blob models.Blob
	if err := s.db.Raw(ctx, `SELECT id, storage FROM blobs
		WHERE did = ? AND cid = ? AND EXISTS (
			SELECT 1 FROM public_blob_refs WHERE did = blobs.did AND blob_cid = ?
		)`, nil, did, c.Bytes(), c.String()).Scan(&blob).Error; err != nil {
		logger.Error("error looking up blob", "error", err)
		return helpers.ServerError(e, nil)
	}
	if blob.ID == 0 {
		return e.JSON(400, map[string]string{"error": "BlobNotFound", "message": "Blob not found"})
	}

	buf := new(bytes.Buffer)

	if blob.Storage == "sqlite" {
		var parts []models.BlobPart
		if err := s.db.Raw(ctx, "SELECT * FROM blob_parts WHERE blob_id = ? ORDER BY idx", nil, blob.ID).Scan(&parts).Error; err != nil {
			logger.Error("error getting blob parts", "error", err)
			return helpers.ServerError(e, nil)
		}

		// TODO: we can just stream this, don't need to make a buffer
		for _, p := range parts {
			buf.Write(p.Data)
		}
	} else if blob.Storage == "s3" {
		if !(s.s3Config != nil && s.s3Config.BlobstoreEnabled) {
			logger.Error("s3 storage disabled")
			return helpers.ServerError(e, nil)
		}

		blobKey := fmt.Sprintf("blobs/%s/%s", urepo.Repo.Did, c.String())

		if s.s3Config.CDNUrl != "" {
			redirectUrl := fmt.Sprintf("%s/%s", s.s3Config.CDNUrl, blobKey)
			return e.Redirect(302, redirectUrl)
		}

		body, err := s.getS3Blob(ctx, urepo.Repo.Did, c)
		if err != nil {
			logger.Error("error getting blob from s3", "error", err)
			return helpers.ServerError(e, nil)
		}
		defer body.Close()

		if _, err := io.Copy(buf, body); err != nil {
			logger.Error("error reading blob", "error", err)
			return helpers.ServerError(e, nil)
		}
	} else {
		logger.Error("unknown storage", "storage", blob.Storage)
		return helpers.ServerError(e, nil)
	}

	// The reference's getBlob security headers: no content sniffing, a
	// download rather than a rendered page, and a sandbox with nothing
	// allowed in case a browser renders it anyway, so an uploaded HTML or SVG
	// file can't run script on this origin. Cocoon keeps no trustworthy
	// mime type per blob, so the type stays application/octet-stream.
	h := e.Response().Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set(echo.HeaderContentDisposition, fmt.Sprintf("attachment; filename=%q", c.String()))
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set(echo.HeaderContentLength, strconv.Itoa(buf.Len())) // HEAD asks for this

	return e.Stream(200, "application/octet-stream", buf)
}
