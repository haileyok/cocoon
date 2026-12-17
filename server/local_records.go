package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/rawjson"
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
	var blocks []models.Block
	if err := s.db.Raw(ctx, "SELECT cid, CASE WHEN length(value) <= ? THEN value END AS value FROM blocks WHERE did = ? AND rev > ? ORDER BY rev LIMIT ?",
		nil, maxNodeBytes, did, rev, maxRecentBlocks+1).Scan(&blocks).Error; err != nil {
		return nil, fmt.Errorf("read recent blocks: %w", err)
	}
	if len(blocks) == 0 || len(blocks) > maxRecentBlocks {
		return local, nil
	}
	keys := recentKeys(blocks)
	if len(keys) == 0 {
		return local, nil
	}

	where, args := []string{}, []any{postCollection, profileCollection, did, rev}
	for collection, rkeys := range keys {
		where = append(where, "(nsid = ? AND rkey IN ?)")
		args = append(args, collection, rkeys)
	}
	var records []models.Record
	if err := s.db.Raw(ctx, "SELECT nsid, rkey, cid, created_at, CASE WHEN nsid IN (?, ?) THEN value END AS value FROM records WHERE did = ? AND created_at > ? AND ("+
		strings.Join(where, " OR ")+") ORDER BY created_at LIMIT ?", nil, append(args, maxLocalRecords)...).Scan(&records).Error; err != nil {
		return nil, fmt.Errorf("read recent records: %w", err)
	}
	if len(records) == 0 {
		return local, nil
	}
	// There are no more records after rev than recent blocks, so this finds an
	// older one soon or not at all.
	var older int
	if err := s.db.Raw(ctx, "SELECT 1 FROM records WHERE did = ? AND created_at <= ? LIMIT 1", nil, did, rev).Scan(&older).Error; err != nil {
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

// recentKeys finds the keys of the records among blocks in the tree nodes that
// are there too, by collection.
func recentKeys(blocks []models.Block) map[string][]string {
	recent := make(map[string]bool, len(blocks))
	for _, b := range blocks {
		recent[string(b.Cid)] = true
	}
	keys := map[string][]string{}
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
				keys[collection] = append(keys[collection], rkey)
			}
		}
	}
	return keys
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
	if !rawjson.Valid(b) {
		return nil, fmt.Errorf("record has no JSON form")
	}
	return b, nil
}
