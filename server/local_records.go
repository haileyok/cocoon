package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/jsonscan"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/recentblocks"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/mst"
)

const (
	postCollection    = "app.bsky.feed.post"
	profileCollection = "app.bsky.actor.profile"

	// maxLocalRecords is how many of the records an AppView hasn't seen are
	// looked at, oldest first.
	maxLocalRecords = 10
	// maxRecentBlocks bounds the search for them. An AppView this far behind
	// gets no help.
	maxRecentBlocks = 1000
	// maxNodeBytes is more than any tree node takes whose keys are normal.
	maxNodeBytes = 32 << 10
)

// localRecord is a record the AppView may not have seen yet.
type localRecord struct {
	uri, cid  string
	indexedAt string // in the form AppViews use, which sorts by time
	value     json.RawMessage
}

// localRecords are those of one account that AppViews make views of.
type localRecords struct {
	profile *localRecord
	posts   []localRecord // oldest first
}

// lag is how long ago the oldest of them was written.
func (l *localRecords) lag(now time.Time) time.Duration {
	oldest := ""
	if l.profile != nil {
		oldest = l.profile.indexedAt
	}
	for _, post := range l.posts {
		if oldest == "" || post.indexedAt < oldest {
			oldest = post.indexedAt
		}
	}
	at, err := time.Parse(time.RFC3339, oldest)
	if err != nil {
		return 0
	}
	return now.Sub(at)
}

// recordsSince returns what did wrote after the commit rev, as the reference's
// getRecordsSinceRev does. It is empty if everything is newer than rev, as
// after an account moved here: the AppView knows another history then.
//
// Records are not indexed by the time they were written, which would slow down
// every write. Blocks are. The new ones hold each new record and the tree
// nodes on the way to it, and those have the record's key.
func (s *Server) recordsSince(ctx context.Context, did, rev string) (*localRecords, error) {
	local := &localRecords{}
	if _, err := atmos.ParseTID(rev); err != nil {
		return local, nil
	}
	blocks, err := s.blocksSince(ctx, did, rev)
	if err != nil {
		return nil, fmt.Errorf("read recent blocks: %w", err)
	}
	if len(blocks) == 0 || len(blocks) > maxRecentBlocks {
		return local, nil
	}
	collections, rkeys := recentKeys(blocks)
	if len(rkeys) == 0 {
		return local, nil
	}

	// This may also match a record whose key has one's collection and another's
	// rkey, which belongs here just as well if it is new. Naming the pairs, with
	// an OR between them, makes SQLite read all of the account's records.
	var records []models.Record
	if err := s.db.Raw(ctx, "SELECT nsid, rkey, cid, created_at, CASE WHEN nsid IN (?, ?) THEN value END AS value FROM records WHERE did = ? AND nsid IN ? AND rkey IN ? AND created_at > ? ORDER BY created_at LIMIT ?",
		nil, postCollection, profileCollection, did, collections, rkeys, rev, maxLocalRecords).Scan(&records).Error; err != nil {
		return nil, fmt.Errorf("read recent records: %w", err)
	}
	if len(records) == 0 {
		return local, nil
	}
	// There are no more records after rev than recent blocks, so this finds an
	// older one soon or not at all. The order keeps Postgres on the account's own
	// rows, where it would scan the table otherwise.
	var older int
	if err := s.db.Raw(ctx, "SELECT 1 FROM records WHERE did = ? AND created_at <= ? ORDER BY nsid, rkey LIMIT 1", nil, did, rev).Scan(&older).Error; err != nil {
		return nil, fmt.Errorf("look for an older record: %w", err)
	}
	if older == 0 {
		return local, nil
	}

	for _, record := range records {
		if record.Nsid != postCollection && (record.Nsid != profileCollection || record.Rkey != "self") {
			continue
		}
		tid, err := atmos.ParseTID(record.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("record %s/%s has no write time: %w", record.Nsid, record.Rkey, err)
		}
		value, err := storedRecordJSON(record.Value)
		if err != nil {
			return nil, fmt.Errorf("record %s/%s: %w", record.Nsid, record.Rkey, err)
		}
		r := localRecord{
			uri:       "at://" + did + "/" + record.Nsid + "/" + record.Rkey,
			cid:       record.Cid,
			indexedAt: httpclient.FormatISO8601(tid.Time()),
			value:     value,
		}
		if record.Nsid == profileCollection {
			local.profile = &r
		} else {
			local.posts = append(local.posts, r)
		}
	}
	return local, nil
}

// blocksSince returns the blocks that did's repo has got since the commit rev, or
// more than maxRecentBlocks of them. Those that can't be tree nodes have no value.
func (s *Server) blocksSince(ctx context.Context, did, rev string) ([]models.Block, error) {
	var rows []struct{ Cid, Value, Root []byte }
	if err := s.db.Raw(ctx, "SELECT cid, value, NULL AS root FROM (SELECT cid, CASE WHEN length(value) <= ? THEN value END AS value FROM blocks WHERE did = ? AND rev > ? ORDER BY rev LIMIT ?) AS newer"+
		" UNION ALL SELECT NULL, data, root FROM recent_blocks WHERE did = ? AND "+recentblocks.Current,
		nil, maxNodeBytes, did, rev, maxRecentBlocks+1, did).Scan(&rows).Error; err != nil {
		return nil, err
	}
	blocks := make([]models.Block, 0, len(rows))
	for _, row := range rows {
		if row.Root == nil {
			blocks = append(blocks, models.Block{Cid: row.Cid, Value: row.Value})
			continue
		}
		recent, err := recentblocks.Decode(row.Root, row.Value)
		if err != nil {
			return nil, err
		}
		for _, e := range recent.Entries {
			if e.Rev > rev {
				blocks = append(blocks, models.Block{Cid: e.CID.Bytes(), Value: e.Data})
			}
		}
	}
	return blocks, nil
}

// recentKeys finds the keys of the records among blocks in the tree nodes that
// are there too. It returns their collections and their rkeys.
func recentKeys(blocks []models.Block) (collections, rkeys []string) {
	recent := make(map[string]bool, len(blocks))
	for _, b := range blocks {
		recent[string(b.Cid)] = true
	}
	for _, b := range blocks {
		// A tree node starts like this: a map whose first key is "e".
		if len(b.Value) < 3 || b.Value[0] != 0xa2 || b.Value[1] != 0x61 || b.Value[2] != 'e' {
			continue
		}
		node, err := mst.DecodeNodeData(b.Value)
		if err != nil {
			continue
		}
		var key []byte
		for _, entry := range node.Entries {
			if entry.PrefixLen > len(key) {
				break
			}
			key = append(key[:entry.PrefixLen:entry.PrefixLen], entry.KeySuffix...)
			if !recent[string(entry.Value.Bytes())] {
				continue
			}
			if collection, rkey, ok := strings.Cut(string(key), "/"); ok {
				rkeys = append(rkeys, rkey)
				if !slices.Contains(collections, collection) {
					collections = append(collections, collection)
				}
			}
		}
	}
	return collections, rkeys
}

// storedRecordJSON is a stored record as getRecord shows it.
func storedRecordJSON(stored []byte) (json.RawMessage, error) {
	value, err := lexdata.DecodeStoredRecord(stored)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return jsonscan.Parse(b)
}
