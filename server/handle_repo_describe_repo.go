package server

import (
	"fmt"
	"strings"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

type ComAtprotoRepoDescribeRepoResponse struct {
	Did             string           `json:"did"`
	Handle          string           `json:"handle"`
	DidDoc          *identity.DidDoc `json:"didDoc"`
	Collections     []string         `json:"collections"`
	HandleIsCorrect bool             `json:"handleIsCorrect"`
}

func (s *Server) handleDescribeRepo(e echo.Context) error {
	ctx := e.Request().Context()

	params, err := xrpc.GetParams(e, "com.atproto.repo.describeRepo")
	if err != nil {
		return xrpc.Write(e, err)
	}
	repo, err := s.repoForRead(e, params.String("repo"))
	if err != nil {
		return xrpc.Write(e, err)
	}
	doc, err := s.passport.FetchDoc(ctx, repo.Did)
	if err != nil {
		s.logger.Warn("could not resolve a hosted DID", "did", repo.Did, "error", err)
		return xrpc.InvalidRequest(e, "Could not resolve DID: "+repo.Did)
	}

	// From one collection to the next in the index. DISTINCT reads an entry
	// for each record.
	collections, err := readRepo(ctx, s, repo.Did, func() (collections []string, err error) {
		err = s.db.Raw(ctx, `WITH RECURSIVE collection(nsid) AS (
			SELECT MIN(nsid) FROM records WHERE did = ?
			UNION ALL
			SELECT (SELECT MIN(nsid) FROM records WHERE did = ? AND nsid > collection.nsid)
			FROM collection WHERE collection.nsid IS NOT NULL
		) SELECT nsid FROM collection WHERE nsid IS NOT NULL ORDER BY nsid`, nil, repo.Did, repo.Did).Scan(&collections).Error
		return collections, err
	})
	if err != nil {
		return xrpc.Write(e, fmt.Errorf("listing the collections of %s: %w", repo.Did, err))
	}
	if collections == nil {
		collections = []string{}
	}

	return e.JSON(200, ComAtprotoRepoDescribeRepoResponse{
		Did:             repo.Did,
		Handle:          repo.Handle,
		DidDoc:          doc,
		Collections:     collections,
		HandleIsCorrect: repo.Handle == docHandle(doc),
	})
}

// docHandle is the handle that a DID document gives, as it is written there.
func docHandle(doc *identity.DidDoc) string {
	for _, alias := range doc.AlsoKnownAs {
		if handle, ok := strings.CutPrefix(alias, "at://"); ok {
			return handle
		}
	}
	return ""
}
