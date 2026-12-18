package server

import (
	"bytes"
	"context"
	"fmt"
	"math/bits"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/recentblocks"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

// getBlocksMaxCids bounds one getBlocks request. The reference PDS has no
// explicit cap, but Node's 16 KiB header limit holds a query to roughly 270
// CIDs; Go's 1 MiB default would allow ~17,000.
const getBlocksMaxCids = 1000

func (s *Server) handleGetBlocks(e echo.Context) error {
	ctx := e.Request().Context()

	params, err := xrpc.GetParams(e, "com.atproto.sync.getBlocks")
	if err != nil {
		return xrpc.Write(e, err)
	}

	// Duplicates are dropped, as the reference PDS's block map does, so a
	// request can't ask for one large block over and over.
	wanted := params.Strings("cids")
	seen := make(map[cidutil.Key]struct{}, len(wanted))
	var cids []cidutil.Key
	for _, cs := range wanted {
		c, err := cidutil.DecodeKey(cs)
		if err != nil {
			return xrpc.InvalidRequest(e, "Invalid CID: "+cs)
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		cids = append(cids, c)
	}
	if len(cids) > getBlocksMaxCids {
		return xrpc.InvalidRequest(e, fmt.Sprintf("at most %d cids per request", getBlocksMaxCids))
	}

	repo, err := s.repoForRead(e, params.String("did"))
	if err != nil {
		return xrpc.Write(e, err)
	}

	// Fetch every block before answering, so a missing one is a 400 rather
	// than a truncated CAR. Memory is bounded by the dedupe and the cap above.
	blocks, err := s.readBlocks(ctx, repo.Did, cids)
	if err != nil {
		return xrpc.Write(e, fmt.Errorf("reading blocks of %s: %w", repo.Did, err))
	}
	var missing []string
	for _, c := range cids {
		if _, ok := blocks[string(c.Bytes())]; !ok {
			missing = append(missing, c.String())
		}
	}
	if len(missing) > 0 {
		return xrpc.InvalidRequest(e, "Could not find cids: "+strings.Join(missing, ","))
	}

	// The CAR has no root: these are some blocks, not a tree.
	header, err := carutil.Header()
	if err != nil {
		return xrpc.InternalError(e, err)
	}
	res := e.Response()
	res.Header().Set(echo.HeaderContentType, carType)
	res.WriteHeader(200)
	if _, err := res.Write(header); err != nil {
		return nil // client went away
	}
	for _, c := range cids {
		if err := carutil.WriteBlock(res, c.Bytes(), blocks[string(c.Bytes())]); err != nil {
			return nil
		}
	}
	return nil
}

// readBlocks returns those of the blocks that did has, by the bytes of their
// CIDs.
func (s *Server) readBlocks(ctx context.Context, did string, cids []cidutil.Key) (map[string][]byte, error) {
	if len(cids) == 0 {
		return nil, nil
	}
	list := make([][]byte, 0, 2*len(cids))
	for _, c := range cids {
		list = append(list, c.Bytes())
	}
	// Round up to a power of two. A statement for every length would push
	// others out of each connection's cache of prepared statements.
	for bits.OnesCount(uint(len(list))) > 1 {
		list = append(list, list[0])
	}
	type block struct{ Cid, Value, Root []byte }
	rows, err := readStoredBlocks(ctx, s, did, func() (rows []block, err error) {
		query, args := "SELECT cid, value, NULL AS root FROM blocks WHERE did = ? AND cid IN ?", []any{did, list}
		if !s.noRecentBlocks.Load() {
			query += " UNION ALL SELECT NULL, data, root FROM recent_blocks WHERE did = ? AND " + recentblocks.Current
			args = append(args, did)
		}
		err = s.db.Raw(ctx, query, nil, args...).Scan(&rows).Error
		return rows, err
	})
	if err != nil {
		return nil, err
	}
	blocks, hasRow := make(map[string][]byte, len(rows)), false
	for _, row := range rows {
		if row.Root == nil {
			blocks[string(row.Cid)] = row.Value
			continue
		}
		hasRow = true
		recent, err := recentblocks.Decode(row.Root, row.Value)
		if err != nil {
			return nil, err
		}
		for _, e := range recent.Entries {
			if raw := e.CID.Bytes(); slices.ContainsFunc(list, func(c []byte) bool { return bytes.Equal(c, raw) }) {
				blocks[string(raw)] = e.Data
			}
		}
	}
	if !hasRow && len(blocks) < len(cids) {
		if err := headStored(ctx, s.db, did); err != nil {
			return nil, err
		}
	}
	return blocks, nil
}
